from communication_sockets import Client, Server
from sdjwt_processor import SDJWTProcessor
from sdjwt_authentication import SDJWT_Authentication
from wallet_connector import WalletConnector
from threading import Thread
import time
import json
import queue
import random
import socket
import sys
from basic_logger import logger
from didcomm_helper import DIDCommMessageWrapper, ClientWebResolver
from ssi_psi_crypto import SUITE_ID, new_session_key, reexponentiate
from ssi_psi_crypto.rfc9380_p256 import hash_to_curve, scalar_mul, serialize_compressed
import asyncio
from urllib.parse import unquote
import base64

logger = logger.getLogger(__name__)

class PeerAgent():
    """
    Summary: A peer defines all the agent's activity a peer has to do, 
    i.e. fetching VCs from the wallet, generating VPs, setting up the fixed RFC 9380 group profile, PSI, etc.
    """
    
    def __init__(self):
      
        # period within that invitations are being sent (seconds).
        self.invite_interval = 1

        # PSI group profile. The paper-conformant implementation uses the fixed
        # RFC 9380 suite P256_XMD:SHA-256_SSWU_RO_; peers do not generate or
        # negotiate an ad-hoc DH modulus. A fresh CSPRNG scalar is sampled for
        # every protocol session.
        self.psi_suite_id = SUITE_ID
        self.psi_key = None
        self.my_blinded_disclosures_Y = []
        self.other_Y = []  # [salt, base64url(compressed P-256 point)]
        self.my_k_list = []
        self.rec_k_list = []

        # global "memory" for communication threads.
        # contains messages from the communication protocol
        self.message_queue = queue.Queue(maxsize=1000)
        
        # load peer configuration: IP-address, DID, socket-ports, wallet ID, etc.
        with open("host_config.json", "r") as file:
            self.config = json.load(file)

        # peer's configuration from config file.
        self.my_port = self.config["port"]
        self.my_bc_port = self.config["bc_port"]
        self.my_bc_ip = self.config["bc_ip"]
        self.my_wallet_id = self.config["wallet_id"]
        self.my_wallet_host_addr = self.config["wallet_host_addr"]
        
        # wallet
        self.my_wallet = WalletConnector(self.my_wallet_id, self.my_wallet_host_addr)
        self.my_dids = self.my_wallet.get_dids_from_wallet()

        # for negotiating a master peer
        self.my_role_prio = random.randrange(1, 10000)
        logger.debug(f"Init random number: {self.my_role_prio}")

        # this is the SD-JWT processor for my SD-JWT.
        self.my_sdjwt_proc = SDJWTProcessor()
        # this is the SD-JWT processor for the other peer's SD-JWT (verification-related).
        self.other_sdjwt_proc = SDJWTProcessor()
        
        # uses the online resolver from the DIF.
        self.did_online_resolver = ClientWebResolver()

        self.my_did = ""
        # self.didcomm_wrapper = ""
        self.verifiable_presentation = ""
        self.my_disclosures = []
        self.my_selected_disclosures = []
        self.my_issuance = []
        self.other_did = ""
        self.other_did_doc = {}
        self.other_vp = ""
        self.other_disclosures = []

        # socket communication (Server, Client), used for message exchange
        hostname = socket.gethostname()
        self.my_addr = socket.gethostbyname(hostname)
        self.server = Server(self.message_queue, self.my_addr, self.my_port, self.my_bc_port)
        Thread(target=self.server.listen_for_broadcast).start()
        Thread(target=self.server.listen).start()
        self.client = Client(self.my_bc_ip, self.my_port, self.my_bc_port)

        self.found_peer = False
        self.i_am_master = False # indicates the peer, who initializes the PSI protocol
        self.is_ack_sent = False
        self.is_fin = False
        self.is_fin_ack = False
        self.is_psi_done = False
        self.is_auth_successful = False

        # global counter. Used as a index for the P2P communication.
        self.i = 0
        
        # to contact the other peer. Currently this is the IP-address
        self.other_peer_addr = ""

        # threads for the peer_agent module.
        self.broadcast_thread = Thread(target=self.send_invite_periodically)
        message_handler_thread = Thread(target=self.handle_messages)
        message_handler_thread.start()
        
        # PSI-related
        self.peer_match_Ys = []
        self.matching_disclosures = []

    # several helper functions, to be used by UI

    def get_my_dids(self):
        return self.my_dids
    
    def set_did(self, did_idx):
        did_diddoc = self.my_dids[did_idx]
        self.my_did = did_diddoc["did"]
        self.my_did_doc = did_diddoc["document"]
        logger.debug(f"My DID: {self.my_did}")
        logger.debug(f"My DID Document: {self.my_did_doc}")
        
        # TODO: keystore_location not needed when unencrypted DIDComm is used.
        # can be initialized if DID has been selected.
        self.didcomm_wrapper = DIDCommMessageWrapper(self.my_did, self.my_did_doc, keystore_location="./example-secrets/didcomm_secrets.json")

    def set_invitation_interval(self, interval):
        self.invite_interval = interval
    
    def set_prime_num_size(self, size):
        # Backwards-compatible GUI hook. The paper-conformant profile uses a
        # fixed P-256 group, so there is no configurable prime size.
        logger.debug("Ignoring prime-size setting: SSI-PSI uses fixed P-256.")
    
    def start_invitation(self):
            logger.debug("1.: START INVITATION PHASE: Peer starts sending invitation broadcasts.")
            self.broadcast_thread.start()
            
    def set_my_vp (self, vp):
        self.verifiable_presentation = vp

###################################### Invitation phase ####################################################

    # send invitation broadcasts each second.
    # Currently runs over UDP broadcasts via sockets.
    def send_invite_periodically(self):
        invitation = {
            "type": "inv",
            "ip": self.my_addr,
            "port": self.my_bc_port,
            "did": self.my_did
        }

        invitation = json.dumps(invitation)
        while True:
            if not self.found_peer:# and self.my_vp: # wait until a VP is created!
                self.client.send_broadcast(invitation)
                logger.debug(f"Broadcast sent: {invitation}")
                time.sleep(self.invite_interval)

    # one peer must be master to initiate Diffie-Hellman (PSI-protocol), etc.
    # this will be solved by random numbers.
    # the peer with the higher number beats the other.
    def negotiate_master_peer(self, other_peer_prio):
        
        while self.my_role_prio == other_peer_prio:
            self.my_role_prio = random.randrange(1, 10000)
            logger.warning(f"Master peer negotiation: We both have same random numbers, reinitialize random number...")
        if (self.my_role_prio > other_peer_prio):
            self.i_am_master = True
            logger.debug(f"I will be MASTER peer")

###################################### Message handling ####################################################

    # verifiy data from queue is JSON or not
    def _is_valid_json(self, content):
        try:
            json.loads(content)
        except:
            return False
        return True

    # Check if the received message is a DIDComm message or an invitation.
    def _try_extract_message(self, msg: str) -> dict:
        
        message = json.loads(msg)
        if(message["type"] == "inv"):
            return message
        else:
            unpacked_msg = asyncio.run(self.didcomm_wrapper.unpack_message(message))
            return unpacked_msg.message.body

    # runs in a separate thread to look for messages and then call functions accordingly.
    def handle_messages(self):
        while True:

            # get data from message queue if any.
            queue_content = self.message_queue.get()
            msg = queue_content

            logger.debug(f"Message Handler: Handle received message: {msg}")

            # Check if message is DIDComm and if so, unpack DIDComm message.
            # UDP broadcasts are currently not packed as DIDComm messages, therefore this check is needed.
            data = self._try_extract_message(msg)
       
            if("type" in data):
                # is it an invitation broadcast? yes: respond with an acknowledgement to the IP sent with the broadcast
                if(data["type"] == "inv" and not self.is_ack_sent and not self.verifiable_presentation == ""):
                    self.found_peer = True
                    logger.debug(f"1. Peer received 'INV', I stop sending broadcasts.")
                    self.other_did = data["did"] # store DID of other peer for later processing
                    self.other_did_doc = self.did_online_resolver.resolve(self.other_did)
                    logger.debug(f"DID Document of the other peer: {self.other_did_doc}")
                    self.send_acknowledgement(data["ip"])

                if(data["type"] == "ack"):
                    self.found_peer = True
                    logger.debug(f"1. Peer received 'ACK'")
                    if(not self.is_ack_sent):
                        logger.debug(f"1. I also send 'ACK': {data['did']}")
                        self.other_did = data["did"] # store DID of other peer for later processing
                        
                        # resolve DID to DIDDoc
                        self.other_did_doc = self.did_online_resolver.resolve(self.other_did)
                        logger.debug(f"DID Document of the other peer: {self.other_did_doc}")
                        self.send_acknowledgement(data["ip"])
                    if data.get("psi_suite") != self.psi_suite_id:
                        raise ValueError(f"Unsupported PSI suite: {data.get('psi_suite')}")
                    self.negotiate_master_peer(data["prio"])
                    self.other_peer_addr = data["ip"]
                    logger.debug(f"1. END INVITATION PHASE: Now we know each other")

                    logger.debug("2. START PSI GROUP SETUP.")
                    self.setup_psi_group()
                    logger.debug("2. END PSI GROUP SETUP.")
                    self.send_vp_to_verify()
                
                if(data["type"] == "vp"):
                    self.other_vp = data["vp"] # Received b64 encoded
                    logger.debug(f"RECEIVED VP, start with PSI")

                    # TODO: Verification of the Holder signature (Verify a Key Binding JWT)
                    # Currently only verifies Issuer-signed JWT signature.
                    if(self.other_sdjwt_proc.verify_signature(self.other_vp, self.other_did_doc["didDocument"]["verificationMethod"][0]["publicKeyJwk"])):
                        logger.debug("Verified signature over Issuer-signed JWT.")
                        
                        # if signature(s) were valid proceed with preparing and exchanging the blinded disclosures.
                        self.setup_psi()
                    else:
                        logger.error("Verification of Verifiable Presentation failed.")
                        sys.exit("Verification of Verifiable Presentation failed. Terminated communication.")

                if(data["type"] == "y"):
                    if data.get("psi_suite") != self.psi_suite_id:
                        raise ValueError(f"Unsupported PSI suite: {data.get('psi_suite')}")
                    self.other_Y = data["y"]
                    self.compute_key()

                # receive the key that has been computed by the 
                # other peer based on your sent blinded disclosure (Y).
                if(data["type"] == "k"):
                    self.my_k_list.append((data["k"], data["y_correspond"]))
                    if(not self.is_fin):
                        logger.debug(f"RECEIVED K, send next Y")
                        self.send_next_y()
                        
                if(data["type"] == "fin" and not self.is_fin):
                    logger.debug(f"RECEIVED FIN")
                    self.is_fin = True
                    self.send_next_y()

                # to make sure each peer is ready for PSI.
                if(data["type"] == "fin_ack" and not self.is_fin_ack):
                    logger.debug(f"RECEIVED FIN ACK. SEND FIN ACK TOO AND START PSI.")
                    dc_msg = asyncio.run(self.didcomm_wrapper.create_plain_message({"type": "fin_ack"}, self.other_did))
                    fin_ack = dc_msg
                    self.client.send(self.other_peer_addr, fin_ack)
                    self.is_fin_ack = True
                    self.compute_psi()

                    # if any matches exist start authentication of the claims.
                    if(self.is_psi_done):
                        logger.debug("5. Authenticate Matching disclosures with SD-JWT")

                        # concatenate verifiable presentation with matching disclosures 
                        # to build a full verifiable presentation.
                        full_vp = self.build_other_peer_sdjwt()

                        # parse SD-JWT for _sd claims and separate header, payload and signature.
                        # required to authenticate the disclosures with the issuer-signed JWT.
                        self.other_sdjwt_proc.separate_sdjwt(full_vp)
                        auth = SDJWT_Authentication(self.matching_disclosures)
                        matches = auth.traverse_sdjwt(self.other_sdjwt_proc.decoded_payload_obj)
                        if(matches):
                            self.is_auth_successful = True
                            logger.info("Authentication sucessful. Disclosures are valid.")
                        else:
                            self.is_auth_successful = False
                            logger.info("Authentication failed. Disclosures are invalid.")
            
            else:
                logger.error("Received invalid message format. No 'type' property found. Drop message.")

    # acknowledge via TCP to the invitation broadcast.
    def send_acknowledgement(self, dest_addr):
        ack_msg = {
            "type": "ack",
            "prio": self.my_role_prio,
            "ip": self.my_addr,
            "port": self.config["port"],
            "did": self.my_did,
            "psi_suite": self.psi_suite_id
        }

        # pack and send DIDComm message.
        dc_msg = asyncio.run(self.didcomm_wrapper.create_plain_message(ack_msg, self.other_did))
        ack = dc_msg
        self.client.send(dest_addr, ack)
        self.is_ack_sent = True

    # TODO: Currently only supports to select one VC from the wallet.
    # Selection from all available VCs in the wallet has to be implemented.
    def get_my_presentation_from_wallet(self):
        """
        Summary:" Perform REST request to get a presentation from walt.id wallet.
        Presentation consists of a list of presentations (dicts) containing the entire document (base64url encoded) as well as the parsed disclosures and the base64url encoded disclosure string.
        """

        self.my_issuance = []

        # request presentation from wallet.
        request_url = self.my_wallet.verifiy_and_present_sdjwt()
        decoded_request_url = unquote(request_url)

        presentation_request_data = self.my_wallet.request_presentation(decoded_request_url)
        logger.debug(f"Presentation request data: {presentation_request_data}")

        self.my_issuance = presentation_request_data

        # process my own SD-JWT to extract all required parts (header, payload, signature).
        self.my_sdjwt_proc.separate_sdjwt(self.my_issuance)

    def load_all_my_disclosures(self):
        self.my_disclosures = self.my_sdjwt_proc.decoded_disclosures
    
    def clear_all_my_disclosures(self):
        self.my_sdjwt_proc.clear_all_disclosures()

    def get_selected_disclosures(self, indices_selected_disclosures):
        self.my_selected_disclosures = [] # empty the list for each new disclosure selection.
        
        for i in indices_selected_disclosures:
           self.my_selected_disclosures.append(self.my_sdjwt_proc.decoded_disclosures[i])

    def build_null_presentation(self, indices_selected_disclosures):
        self.verifiable_presentation = ""
        selected_disclosures = ""
        for i in indices_selected_disclosures:
            selected_disclosures = selected_disclosures + f"{self.my_sdjwt_proc.disclosures[i]}"
            selected_disclosures = selected_disclosures + "~" # according to SD-JWT specification.
        logger.debug("Selected Disclosures B64: %s" % selected_disclosures)

        # build verifiable presentation
        self.verifiable_presentation = self.my_sdjwt_proc.header + "." + self.my_sdjwt_proc.payload + "." + self.my_sdjwt_proc.signature
        logger.debug("My Verifiable Presentation: %s" % self.verifiable_presentation)

    # pack VP into a wrapper JSON of type "vp" and send as DIDComm message.
    def send_vp_to_verify(self):
        if(self.verifiable_presentation != ""):
            vp_msg = {
            "type": "vp"
            }

            vp_msg.update({"vp": str(self.verifiable_presentation)})
            
            # pack and send DIDComm message.
            dc_msg = asyncio.run(self.didcomm_wrapper.create_plain_message(vp_msg, self.other_did))
            vp = dc_msg
            self.client.send(self.other_peer_addr, vp)

########################################### PSI group setup / blinding ######################################################

    def setup_psi_group(self):
        """Initialize the fixed RFC 9380 / P-256 PSI profile for this session."""
        self.psi_key = new_session_key()
        logger.debug(f"PSI suite: {self.psi_suite_id}")

    @staticmethod
    def _b64url_encode(raw: bytes) -> str:
        return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")

    @staticmethod
    def _b64url_decode(value: str) -> bytes:
        return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))

    @staticmethod
    def canonicalize_disclosure(disclosure: str) -> bytes:
        """Deterministic profile-bound encoding of a selected SD-JWT disclosure.

        The current wallet prototype exposes decoded disclosures as
        [salt, claim-name, claim-value].  The salt is deliberately excluded
        from the PSI input; the claim name/value are encoded together with the
        profile identifier to prevent cross-profile ambiguity.
        """
        obj = json.loads(disclosure)
        canonical = {
            "profile": "ssi-psi-sd-jwt-v1",
            "claim": obj[1],
            "value": obj[2],
        }
        return json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

    def create_blinded_disclosure(self, disclosure):
        if self.psi_key is None:
            raise RuntimeError("PSI session key has not been initialized")
        point = hash_to_curve(self.canonicalize_disclosure(disclosure))
        blinded = scalar_mul(point, self.psi_key.scalar)
        return self._b64url_encode(serialize_compressed(blinded))

################################## Prepare PSI: exchange of blinded disclosures between peers #########################################

    def setup_psi(self):
        logger.debug(f"4. START SETUP PSI.")
        logger.debug("ALL MY DISCLOSURES TO BE HASHED: %s" % self.my_selected_disclosures)

        # prepare each selected disclosure and blind them.
        for disclosure in self.my_selected_disclosures:
            
            disclosure_obj = json.loads(disclosure)

            # tuple of the form: [claim-key, claim-value]
            disclosure_tuple = [disclosure_obj[1], disclosure_obj[2]]

            # the list contains all my blinded disclosures of the form:
            # [[blinded-disclosure1, cleartext-disclosure1],..., [blinded-disclosureN, cleartext-disclosureN]]
            # the cleartext-disclosures will never be shared with the other peer. 
            # They are just neeed to get a link of the blinded values to the corresponding cleartexts via the PSI (later).
            self.my_blinded_disclosures_Y.append([self.create_blinded_disclosure(json.dumps(disclosure_tuple)), disclosure])

        # TODO: if no disclosure has been revealed, no more communication is required. --> send fin?

        # send first blinded disclosure (Y) if there is any.
        if(self.my_blinded_disclosures_Y):

            # format is: [salt, blinded-disclosure]
            # the salt value is needed later by the receiver peer 
            # to be able to authenticate the matching disclosures against my issuer-signed JWT.
            salt = json.loads(self.my_blinded_disclosures_Y[0][1])[0]
            self.send_Y_disclosure([salt, self.my_blinded_disclosures_Y[0][0]])
            
            logger.debug(f"SENT FIRST Y: {self.my_blinded_disclosures_Y[0][0]}")
            logger.debug(f"SENT FIRST Y salt: {salt}")

            # keep the peer to peer communication running (like a loop).
            self.i = self.i + 1

        logger.debug(f"MY Y's: {self.my_blinded_disclosures_Y}")
        logger.debug(f"END SETUP PSI")

    # send method for the blinded disclosures.
    def send_Y_disclosure(self, Y):
        public_y_msg = {
            "type": "y",
            "psi_suite": self.psi_suite_id,
            "y": Y
        }

        # pack and send DIDComm message.
        dc_msg = asyncio.run(self.didcomm_wrapper.create_plain_message(public_y_msg, self.other_did))
        public_y = dc_msg
        self.client.send(self.other_peer_addr, public_y)
    
    # send blinded disclosure (Y) one after another. 
    # As long as there are blinded disclosures in my 
    # list of blinded disclosures (my_blinded_disclosures_Y)
    def send_next_y(self):
            # logger.debug(f"i: {self.i}")
            
            if(not self.is_fin and self.i < len(self.my_blinded_disclosures_Y)):
                logger.debug(f"I HAVE MORE DISCLOSURS TO SEND.")
                salt = json.loads(self.my_blinded_disclosures_Y[self.i][1])[0]
                self.send_Y_disclosure([salt, self.my_blinded_disclosures_Y[self.i][0]])
            
            # if other peer does not send blinded disclosures (Y's) anymore because they have already sent fin message, send all of my remaining Y's at once.
            # check whether you got all computed keys (k) back for that you sent blinded disclosures (Y).
            elif (self.is_fin and not (len(self.my_blinded_disclosures_Y) == len(self.my_k_list))):
                logger.debug("OTHER PEER IS READY FOR PSI. SEND ALL MY REMAINING DISCLOSURES AT ONCE.")
                for j in range(self.i, len(self.my_blinded_disclosures_Y)):
                    salt = json.loads(self.my_blinded_disclosures_Y[j][1])[0]
                    self.send_Y_disclosure([salt, self.my_blinded_disclosures_Y[j][0]])

                # send finish message, no more blinded disclosures available on my site.
                dc_msg = asyncio.run(self.didcomm_wrapper.create_plain_message({"type": "fin_ack"}, self.other_did))
                fin_ack = dc_msg
                logger.debug(f"I ALSO HAVE NO MORE DISCLOSURES. CONFIRM WITH FIN ACK.")
                self.client.send(self.other_peer_addr, fin_ack)

            elif(len(self.my_blinded_disclosures_Y) == len(self.my_k_list)):

                logger.debug(f"READY. I HAVE NO MORE DISCLOSURES. SEND FIN.")

                # send finish message, no more blinded disclosures available on my site.
                dc_msg = asyncio.run(self.didcomm_wrapper.create_plain_message({"type": "fin"}, self.other_did))
                self.client.send(self.other_peer_addr, dc_msg)
                
                if(self.is_fin):
                    # send finish message, no more blinded disclosures available on my site.    
                    dc_msg = asyncio.run(self.didcomm_wrapper.create_plain_message({"type": "fin_ack"}, self.other_did))
                    fin_ack = dc_msg
                    logger.debug(f"OTHER PEER IS READY FOR PSI. I'M ALSO DONE. CONFIRM WITH FIN ACK.")
                    self.client.send(self.other_peer_addr, fin_ack)                          
            
            # keep the peer-to-peer communication running (like a loop).
            self.i = self.i + 1
    
    def send_key_result(self, key, y):
        key_msg = {
            "type": "k",
            "k": key,
            "y_correspond": y # required to map the key to the blinded disclosure (Y) where it belongs to.
        }

        # pack and send computed key to a blinded disclosures of a peer back to them.
        dc_msg = asyncio.run(self.didcomm_wrapper.create_plain_message(key_msg, self.other_did))
        key = dc_msg
        self.client.send(self.other_peer_addr, key)
    
    # compute key to a received blinded disclosure (Y) and send key back to owner of Y.
    def compute_key(self):
        logger.debug(f"COMPUTE KEY TO RECEIVED BLINDED DISCLOSURE (Y)")
        logger.debug(f"Received blinded Disclosure: {self.other_Y}")

        # [0]: salt used later for SD-JWT disclosure authentication
        # [1]: base64url-encoded compressed P-256 point. reexponentiate()
        # validates the point before multiplying it with our session scalar.
        raw = self._b64url_decode(self.other_Y[1])
        key_raw = reexponentiate([raw], self.psi_key)[0]
        key = self._b64url_encode(key_raw)

        self.rec_k_list.append([key, self.other_Y[0]])
        self.send_key_result(key, self.other_Y[1])

    # compute PSI if a peer got all keys to their sent blinded disclosures.
    def compute_psi(self):

        logger.debug(f"Received k's: {self.rec_k_list}")

        for received_k in self.rec_k_list:
            for my_key in self.my_k_list:
                logger.debug(f"My k: {my_key[0]}")
                logger.debug(f"Received k: {received_k[0]}")

                if(received_k[0] == my_key[0]):
                    
                    # store matches to make them usable at the end.
                    self.peer_match_Ys.append([my_key[1], received_k[1]])
        
        self._store_matching_disclosures()
    
    def _store_matching_disclosures(self):
        for d in self.my_blinded_disclosures_Y:
            for y in self.peer_match_Ys:
                if (y[0] == d[0]):
                    # required for disclosure authentication: replace my own salt value with the salt of the other peer:
                    clear_disclosure = json.loads(d[1])
                    clear_disclosure[0] = y[1]
                    logger.debug(f"My matching disclosure (salt replaced by salt of the other peer): {clear_disclosure}")
                    self.matching_disclosures.append(json.dumps(clear_disclosure))
        
        logger.debug(f"4. END PSI.")
        logger.debug(f"Matching Disclosures with the other peer: {self.matching_disclosures}")
        self.is_psi_done = True

    # concatenate Issuer-signed JWT with matching disclosures from PSI to get a fully verifiable SDJWT.
    def build_other_peer_sdjwt(self):
        
        fully_verifiable_sdjwt = self.other_vp
        fully_verifiable_sdjwt += "~"
        for i in self.matching_disclosures:
            disc_bytes = i.encode("utf-8")
            disc_b64url = base64.urlsafe_b64encode(disc_bytes).decode("utf-8").rstrip("=")
            fully_verifiable_sdjwt += f"{disc_b64url}~"
        return fully_verifiable_sdjwt

    # if all steps are performed reinitialize agent.
    def stop_communication(self):
        # TODO: disconnect from socket, restart peer.
        self.found_peer = False
