import json
import hashlib
from base64 import urlsafe_b64decode, urlsafe_b64encode
from basic_logger import logger

logger = logger.getLogger(__name__)

class SDJWT_Authentication():
    
  def __init__(self, disclosures: list):
      self.disclosures = disclosures # list of triplets

  # Find all _sd claims in an SD-JWT and verify if they are matching with presented disclosures.
  # Traversal must identify all _sd claims in an SD-JWT (JSON data structure) and MUST replace them with the cleartext claims.
  # On each matching element call function to compare hash and if successful replace hash with cleartext.
  def traverse_sdjwt(self, sdjwt: dict):
      elements = []
      for disclosure in self.disclosures:
        for item_k, item_v in sdjwt.items():
            if (isinstance(item_v, dict)): # is the current item a dictionary?
              elements.extend(self.traverse_sdjwt(item_v))# if dict, then traverse this dict again recursively.
            elif(isinstance(item_v, list)): # or is it a list?
                for i in range(len(item_v)):
                    if (isinstance(item_v[i], dict)): # is it a dict within a list?
                        elements.extend(self.traverse_sdjwt(item_v[i]))
                    elif(item_k == "..." or item_k == "_sd"): # or just another element?
                        valid_claim = self.is_claim_valid(disclosure, item_v[i])
                        if(valid_claim):
                          elements.append(item_v[i])
                        
            elif(item_k == "..."):
                valid_claim = self.is_claim_valid(disclosure, item_v)
                if(valid_claim):
                  elements.append(item_v)
      
      return elements

  # Verification of the matching disclosures by calculating the hash values over the matches.
  # according to 4.2.3 in https://www.ietf.org/archive/id/draft-ietf-oauth-selective-disclosure-jwt-22.html
  def hash_disclosures_for_comparison (self, disclosure):
    
    # load disclosure string (string of a list) as python list:
    disclosure_as_list = json.loads(disclosure)

    # remove whitespaces, etc. and serialize again to JSON list.
    disclosure_serialized = json.dumps(disclosure_as_list, separators=(",", ":"))
    
    # represent disclosure list string as bytes.
    disclosure_bytes = disclosure_serialized.encode("utf-8")

    # encode base64url and then calculate hash over base64url encoded disclosure.
    b64_encoded_disclosure_bytes = urlsafe_b64encode(disclosure_bytes).rstrip(b'=')
    hashed_disclosure = hashlib.sha256(b64_encoded_disclosure_bytes).digest()
    hashed_disclosure_b64 = urlsafe_b64encode(hashed_disclosure).rstrip(b"=").decode('ascii')
    
    return hashed_disclosure_b64

  # compare claim hashes from the issuer-signed JWT with the 
  # hash values over the disclosure matches from the PSI.
  def is_claim_valid(self, disclosure, hashed_claim: str):
    logger.debug("Claim validation:")
    logger.debug(f"Hashed Claim: {hashed_claim}, { type(hashed_claim)}")
    hashed_disclosure = self.hash_disclosures_for_comparison(disclosure)
    logger.debug(f"Hashed disclosure: {hashed_disclosure}, {type(hashed_disclosure)}")
    if (hashed_disclosure == hashed_claim):
       return True
    else:
       return False
