from didcomm.message import Message
from didcomm.pack_plaintext import pack_plaintext
from didcomm.pack_encrypted import pack_encrypted, PackEncryptedResult
from didcomm.unpack import unpack
from didcomm.common.resolvers import ResolversConfig
from didcomm.secrets.secrets_resolver import SecretsResolver, Secret
from didcomm.secrets.secrets_util import generate_ed25519_keys_as_jwk_dict, generate_x25519_keys_as_jwk_dict
from didcomm.did_doc.did_resolver import DIDResolver
from didcomm.common.types import DID, DID_URL, VerificationMaterial, VerificationMaterialFormat, VerificationMethodType, JSON_OBJ
from didcomm.did_doc.did_doc import DIDDoc, VerificationMethod, DIDCommService
from peerdid.dids import create_peer_did_numalgo_2, create_peer_did_numalgo_0
from peerdid.keys import Ed25519VerificationKey, X25519KeyAgreementKey, BaseKey, JsonWebKey2020
from peerdid.dids import resolve_peer_did, KeyFormat
from basic_logger import logger
import json
import copy
from pydid import DIDDocument
import base58
from cryptography.hazmat.primitives.asymmetric import x25519
import requests

logger = logger.getLogger(__name__)

# INFO: DIDPeer class is currently not used because did:key from walt.id is used.
class DIDPeer():

    """
    Summary: Create DIDs with 'peer' method (did:peer:...)
    """

    def __init__(self, keystore_location: str) -> None:
        self.enc_and_signing_keys = ""
        self.keystore_location = keystore_location
        self._create_new_key_pairs() # only create one if needed.
        self._create_peer_did()
        self._create_did_doc()


    # is it necessary to call each time a new DID is created? Or once and then store key in keystore?
    def _create_new_key_pairs(self):

        self.signing_private = x25519.X25519PrivateKey.generate()
        self.signing_public = self.signing_private.public_key().public_bytes_raw()

        self.signing_priv_b58 = base58.b58encode(self.signing_private.private_bytes_raw()).decode()

        self.private = x25519.X25519PrivateKey.generate()
        self.public = self.private.public_key().public_bytes_raw()

        self.priv_b58 = base58.b58encode(self.private.private_bytes_raw()).decode()

        # store private key in keystore file. (MUST NOT be done in production.)
        with open(self.keystore_location, "w") as keystore:
            keystore.write(json.dumps({"x25519": self.priv_b58, "ed25519": self.signing_priv_b58}))

        self.pub_b58 = base58.b58encode(self.public).decode()

    def _get_key_from_keystore(self):
        with open(self.keystore_location, "r") as keystore:
            enc_and_signing_keys = keystore.read()

    def _create_peer_did(self):

        self.did = create_peer_did_numalgo_2(
            encryption_keys=[X25519KeyAgreementKey(base58.b58decode(self.pub_b58))],
            signing_keys=[],
            service=[]
        )
    
    def get_did(self):
        if(self.did):
            return self.did
        else:
            raise ValueError("No DID found.")
        
    def resolve_did_to_did_doc(self, did: str) -> DIDDoc:
        did_doc = resolve_peer_did(did, format=KeyFormat.BASE58)
        converted_did_doc = self._convert_did_doc_from_pydid_to_didcomm(did_doc)
        return converted_did_doc


    def _create_did_doc(self):

        pydid_did_doc = resolve_peer_did(self.did, format=KeyFormat.BASE58)
        self.did_doc = self._convert_did_doc_from_pydid_to_didcomm(pydid_did_doc)

    def get_did_doc(self):
        if(self.did_doc):
            return self.did_doc
        else:
            raise ValueError("No DID Document found.")


    def _convert_did_doc_from_pydid_to_didcomm(self, did_doc):

        verification_methods= []
        for vm in did_doc.verification_method:
            logger.debug(f"Verification method: {vm}")
            verification_methods.append(
                VerificationMethod(
                    id=vm.id,
                    type=vm.type,
                    controller=vm.controller,
                    public_key_base58 = vm.public_key_base58,
                )
            )

        didcomm_did_doc = DIDDoc(
            id=did_doc.id,
            key_agreement=did_doc.key_agreement,
            verification_method=verification_methods,
            service=[]
        )
        return didcomm_did_doc


### DID resolvers ###

class ClientWebResolver:
    """
    Summary: Demo class to use Universalresolver from DIF: https://github.com/decentralized-identity/universal-resolver-python/blob/master/UniversalResolver.py
    
    Used for resolution of did:key DIDs.

    """
    def __init__(self):
        self.resolver_url = "https://uniresolver.io/1.0/identifiers"

    def resolve(self, did):
        try:
            if not self.resolver_url.endswith('/'):
                self.resolver_url += '/'
            url = self.resolver_url + did
            httpResponse = requests.get(url) 
            if httpResponse.status_code == 200:
                return httpResponse.json()
            raise TypeError
        except TypeError:
             logger.info("All web services tested. Please add a working web resolver to the config file and try again.")


class StaticDIDResolver(DIDResolver):

    def __init__(self, docs): 
        self.docs = docs

    async def resolve(self, did):
        return self.docs[did]
        
class StaticSecretsResolver(SecretsResolver):
    def __init__(self, secrets):
        self.secrets = {s.kid: s for s in secrets} #{} 
        for s in secrets:
            frag = s.kid.partition('#')
            self.secrets[frag[1]+frag[2]] = s

        logger.debug("ALL SECRETS %s" % self.secrets)

    async def get_key(self, kid): 
        return self.secrets.get(kid)
    
    async def get_keys(self, kids):
        keys = []

        for k in kids:
            frag = k.partition('#')
            keys.append(self.secrets[frag[1]+frag[2]])

        return  keys#[self.secrets[k] for k in kids if k in self.secrets]

class DIDCommMessageWrapper():

    """
    Summary: Class to wrap arbitrary messages into DIDComm messages
    
    Supports unencrypted DIDComm messages.
    
    Encrypted DIDComm messages do not work, probably due to issues with reference implementation of didomm-python.
    """

    def __init__(self,  did: DID, did_doc, keystore_location) -> None:
        self.did_doc = json.loads(did_doc) #self._convert_did_doc_from_pydid_to_didcomm(did_doc)
        self.did = did
        self.keystore_location = keystore_location

        # load private key:
        with open(self.keystore_location, "r") as keystore:
            self.priv_b58 = keystore.read()

        # This secret is compatible with DIDDocs from walt.id.
        secret = Secret(
            kid = self.did + self.did_doc["keyAgreement"][0],
            type=VerificationMethodType.X25519_KEY_AGREEMENT_KEY_2019,
            verification_material=VerificationMaterial(
                format=VerificationMaterialFormat.JWK,
                value=self.priv_b58
            )
        )

        # setup DID resolver and Secrets resolver in case of encrypted messaging.
        self.resolvers_config = ResolversConfig(
            did_resolver=StaticDIDResolver({self.did: self.did_doc}),
            secrets_resolver=StaticSecretsResolver([secret])
        )

    # redundant from the PeerDID class above. required for did:key conversion from walt.id wallet.
    def _convert_did_doc_from_pydid_to_didcomm(self, did_doc):


        
        verification_methods= []
        for vm in did_doc["verificationMethod"]:
            verification_methods.append(
                VerificationMethod(
                    id=vm["id"],
                    type=vm["type"],
                    controller=vm["controller"],
                    public_key_jwk = vm["publicKeyJwk"],
                )
            )

        didcomm_did_doc = DIDDoc(
            id=did_doc.id,
            key_agreement=did_doc.key_agreement,
            verification_method=verification_methods,
            service=[]
        )
        return didcomm_did_doc

    # no encryption keys required for plain message.
    async def create_plain_message(self, message_body: JSON_OBJ, rec_did: str):
        
        receiver_did = DID(rec_did)

        message = Message(
           id="msg-001",
            type="DIDCommMessage",
            body=message_body,
            frm=self.did,
            to=[receiver_did]
        )

        # creates a DIDComm plain text message.
        packed = await pack_plaintext(
            message = message,
            resolvers_config=self.resolvers_config
        )

        logger.info("Packed plain message: %s" % packed)

        return packed.packed_msg
    
     # to unpack a received DIDComm message. Either encrypted or plain.
    async def unpack_message(self, message):
        unpacked = await unpack(
            packed_msg=json.dumps(message),
            resolvers_config=self.resolvers_config,        
        )

        return unpacked
    

    # TODO: Encrypted DIDcomm is not working: Packed encrypted messages could not be decrypted because of issues of incompatible fields in the encrypted DIDComm message.
    # probably issues within the reference implementation of didcomm-python.
    async def create_encrypted_message(self, message: JSON_OBJ, receiver_did: DID):

        packed = await pack_encrypted(
            message=message,
            to=receiver_did,
            frm=self.did,
            resolvers_config=self.resolvers_config
        )

        logger.debug("Packed encrypted message: ", packed.packed_msg)
        msg = json.loads(packed.packed_msg)
        packed_converted = {
            "protected": msg["protected"],
            "recipients": [
                {
                    "header": 
                    { 
                        "kid": receiver_did + msg["recipients"][0]["header"]["kid"]
                    },
                    "encrypted_key":msg["recipients"][0]["encrypted_key"]
                }
            ],
            "iv": msg["iv"],
            "ciphertext": msg["ciphertext"],
            "tag": msg["tag"]
        }
        return packed_converted
