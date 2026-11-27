from base64 import urlsafe_b64decode, urlsafe_b64encode
import json
import re
from jwcrypto.jwk import JWK
from jwcrypto.jws import JWS
from basic_logger import logger

logger = logger.getLogger(__name__)

class SDJWTProcessor():
    """Summary
    Provides methods for: 
    - splitting an SD-JWT into its parts.
    - verifying a signature over an issuer-signed JWT.
    - TODO: verifying the signature over a null-presentation (key binding JWT).
    """

    def __init__(self) -> None:

        self.disclosures = []
        self.decoded_disclosures = []
        self.vp = ""
        self.decoded_header = ""
        self.decoded_payload = ""
        self.decoded_signature = ""

    def _base64url_decode(self, b64data: str) -> bytes:
        padded = f"{b64data}{'=' * divmod(len(b64data),4)[1]}"
        return urlsafe_b64decode(padded)
    
    def _base64url_encode(self, data: bytes) -> str:
        return urlsafe_b64encode(data).decode("ascii").strip("=")
    
    def clear_all_disclosures(self):
        self.decoded_disclosures.clear()
        self.disclosures.clear()

    # split an SD-JWT into its parts: header, payload, signature, disclosures.
    def separate_sdjwt(self, sdjwt):
        self._get_header_payload_signature(sdjwt)
        self._get_disclosures_from_presentation(sdjwt)

    def _get_header_payload_signature(self, sdjwt):

        separated = []
        
        # check whether the SD-JWT comes directly from walt.id or as string during siganture verification process.
        # TODO: probably use same SD-JWT format for extracting parts for a presentation and for verification of the signature.
        # TODO: This would need an adaption of the VP-building-process in peer_agent.py
        if(isinstance(sdjwt, list)):
            header_payload_sig = sdjwt[0]["document"].split(".")
        else:
            header_payload_sig = sdjwt.split(".")

        self.header = header_payload_sig[0]
        self.payload = header_payload_sig[1]
        self.signature = re.sub(r"~.*", "", header_payload_sig[2])

        # TODO: Key binding extraction not yet implemented.

        self.decoded_header = self._base64url_decode(self.header).decode("utf-8")
        self.decoded_payload = self._base64url_decode(self.payload).decode("utf-8")
        self.decoded_signature = self._base64url_decode(self.signature)

        for disclosure in self.disclosures:
            self.decoded_disclosures.append(self._base64url_decode(disclosure).decode("utf-8"))

        self.decoded_payload_obj = json.loads(self.decoded_payload)

        separated.append(self.decoded_header)
        separated.append(self.decoded_payload)
        separated.append(self.decoded_signature)
        separated.append(self.decoded_disclosures)
    
    def _get_disclosures_from_presentation(self, sdjwt):
        
        if(isinstance(sdjwt, list)):
            self.disclosures = sdjwt[0]["disclosures"].split("~")
        if(isinstance(sdjwt, str)):
            self.disclosures = sdjwt.split("~")
            self.disclosures.remove(self.disclosures[0])

        for disclosure in self.disclosures:
            self.decoded_disclosures.append(self._base64url_decode(disclosure).decode("utf-8"))
        
        logger.debug(f"Disclosures extracted from presentation: {self.decoded_disclosures}")

    # simple getter.
    def get_sd_alg(self):
        header = json.loads(self.decoded_header)
        return header["alg"]
    
    # determine the algorithm used for signature from the SD-JWT header.
    def _determine_sign_alg(self, sign_alg):
        # TODO: Sign alg has to be determined from SD-JWT header. Could be different from ES256.
        pass

    # Method should be used for verification of both,
    # verifiable presentation/null presentation with key binding JWT (holder's public key)
    # and issuer-signed JWT (issuer's public key).
    def verify_signature(self, verifiable_credential, public_key: dict, kty = "OKP", curve = "X25519", sign_alg = "ES256") -> bool:
        is_valid = False
        self._determine_sign_alg(sign_alg)

        self._get_header_payload_signature(verifiable_credential)
        # TODO: distinguish between different key types (JWK, BASE58, ...)

        # build a JWK from base58 public key:
        # b58_pub_key_bytes = base58.b58decode(public_key)

        public_key_from_diddoc = JWK(kty=public_key["kty"], crv=public_key["crv"], x = public_key["x"], y= public_key["y"])

        logger.debug(f"Public key for verification: {public_key_from_diddoc.export_public()}")

        string_to_verify = f"{self.header}.{self.payload}.{self.signature}"

        signature_header_payload = JWS()
        signature_header_payload.deserialize(string_to_verify)
        # signature_header_payload.add_signature(key_from_diddoc, protected={"alg": sign_alg})

        try:
            signature_header_payload.verify(public_key_from_diddoc)
            logger.info("Signature is valid")
            is_valid = True
        except Exception as e:
            logger.info(f"Signature is invalid: {e}")
            is_valid = False

        return is_valid
