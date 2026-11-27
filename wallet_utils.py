import requests
import json
from basic_logger import logger
import sys
import argparse

logger = logger.getLogger(__name__)

class WalletUtils():

    """Summary:
    Provides utilities to prepare the walt.id wallet via API.
    - Issue credentials (self-issuance, as the holder itself issues the credential based on their own cryptographic material)
    - get wallet id
    
    Uses the issuer-API, verifier-API and the wallet-API of the walt.id community stack:
    https://docs.walt.id/community-stack/home
    """
    def __init__(self, my_wallet_host_addr) -> None:
      
        # some initial config parameters.
        # in production a secure keystore MUST be used instead of a file to store the private JWK.
        # keystore key can be exported from walt.id (http://localhost:7104/) dev version under section "Keys".
        self.WALTID_PATH = "./example-secrets/"
        self.KEYSTORE_PATH = "./example-secrets/keystore_signing_key.json"
        
        self.my_wallet_host_addr = my_wallet_host_addr
        
        # connect to wallet by retrieving bearer token with username and password of the walt.id wallet.
        self.BEARER_TOKEN = ""
        self._connect_to_walt_id()

    # helper function to connect to wallet by retrieving a bearer token 
    # with username and password to authorize against the REST API of walt.id.
    def _connect_to_walt_id(self):

        # TODO: Not secure
        with open(self.WALTID_PATH+"user_pass.json", "r") as f:
            user_pass = json.loads(f.read())
        
        headers = {
            "accept": "application/json",
            "Content-Type": "application/json"
        }
        url = f"http://{self.my_wallet_host_addr}:7001/wallet-api/auth/login"
        data = {
            "type":"email",
            "email": user_pass["user"], 
            "password":user_pass["pw"]
        }
        res = requests.post(url=url, headers=headers, json=data)
        logger.debug(f"Wallet Connection response: {res.status_code}")

        if(res.status_code == 200):
            logger.info("Successfully connected to wallet")
            self.BEARER_TOKEN = json.loads(res.content)["token"]
        else:
            logger.error("Failed connecting to wallet.")
            sys.exit()

    # will return an object containing all wallets registered for that wallet instance (should be just one single wallet).
    # ID of the wallet can be copied from CLI and pasted into the host_config.json file.
    def get_wallet_id(self):
        headers = {
            "Authorization": f"Bearer {self.BEARER_TOKEN}",
            "accept": "application/json",
            "Content-Type": "application/json"
        }
        url = f"http://{self.my_wallet_host_addr}:7001/wallet-api/wallet/accounts/wallets"
  
        res = requests.get(url=url, headers=headers)
        if(res.status_code == 200):
            logger.debug(f"Got the following Wallets: {res.json}")
            content = json.loads(res.content)
            print(content)

    def _get_key_from_keystore(self):
        with open(self.KEYSTORE_PATH, "rb") as f:
            key = f.read()
        
        print("Read key: ", key)
        return key
    
    # Demo method to issue a sample SD-JWT. Function has to be called manually.
    # With that method the holder can self-issue an SD-JWT-VC.
    def selfissue_sdjwt(self):

        key = json.loads(self._get_key_from_keystore())
        headers = {
            "Authorization": f"Bearer {self.BEARER_TOKEN}", 
            "Content-Type": "application/json",
            "accept":"text/plain"
            }
        url = f"http://{self.my_wallet_host_addr}:7002/openid4vc/sdjwt/issue"

        jwk = {
            "kty": key["kty"],
            "d": key["d"],
            "crv": key["crv"],
            "kid": key["kid"],
            "x": key["x"],
            "y": key["y"]
        }
        print(jwk)

        data = {
        "issuerKey": {
        "type": "jwk",
        "jwk": jwk
      },
      "issuerDid": "did:key:zDnaeZheZySBqi9bTYZvghNtziNVTvrhdLNZq9koJwCA2hWEK", # Key ID.
      "credentialConfigurationId": "IdentityCredential_vc+sd-jwt",
      "credentialData": {
        "given_name": "John",
        "family_name": "Doe",
        "email": "johndoe@email.com",
        "phone_number": "+1-202-555-0101",
        "address": {
          "street_address": "123 Main St",
          "postal_code": "123",
          "locality": "Anytown",
          "region": "Anystate",
          "country": "US"
        },
        "birthdate": "1993-01-01",
        "organization": "Example Organization",
        "is_student": True,
        "is_over_18": True,
        "is_over_21": True,
        "is_over_65": True
      },
      "mapping": {
        "id": "<uuid>",
        "iat": "<timestamp-seconds>",
        "nbf": "<timestamp-seconds>",
        "exp": "<timestamp-in-seconds:365d>"
      },
      "selectiveDisclosure": { # select claims that have to be selectively disclosable.
        "fields": {
            "email":{
                "sd": True
            },
            "phone_number":{
                "sd": True
            },
            "address":{
                "sd": True
            },
            "given_name": {
                "sd": True
            },
            "family_name": {
                "sd": True
            },
          "birthdate": {
            "sd": True
          },
          "organization": {
            "sd": True
          },
          "is_student": {
            "sd": True
          }
        },
        "decoyMode": "NONE",
        "decoys": 0
      },
      "authenticationMethod": "PRE_AUTHORIZED",
      "standardVersion": "DRAFT13"
    }

        res = requests.post(url=url, headers=headers, json=data)
        print(res.status_code)
        print(res.text)

    # create a new user for the wallet web UI.
    def create_wallet_ui_user(self):

        email = input("Type in an email address:")
        username = input("Please provide a username:")
        password = input("Please provide a password:")

        url = f"http://{self.my_wallet_host_addr}:7001/wallet-api/auth/register"
        
        headers = {
            "Content-Type": "application/json",
        }
        data = {
            "type": "email",
            "name": username,
            "email": email,
            "password": password
        }

        res = requests.post(url=url, headers=headers, json=data)
        logger.info(res.text)
            


# ONLY FOR DEMO REASONS: issues an sd-jwt, signed with the holder's key:
parser = argparse.ArgumentParser(description ='Self-issue SD-JWT or request wallet ID.')

parser.add_argument("-a", "--address", help="Provide a wallet address: IP address or hostname (default: localhost)",required=False)
parser.add_argument("-u", "--user", help="Create a new user for the wallet's web UI.", action="store_true")
parser.add_argument("-i", "--id", action="store_true", help="Retrieve all wallets and their IDs registered for the specified wallet host.")
parser.add_argument("-s", "--selfissue", action="store_true", help="self-issue an SD-JWT that has been specified in wallet_utils.py.")
args = parser.parse_args()

if(args.address):
    address = args.address
else:
    address = "localhost"

wallet = WalletUtils(address)

if(args.id):
    wallet.get_wallet_id()
if(args.selfissue):
    wallet.selfissue_sdjwt()
if(args.user):
    wallet.create_wallet_ui_user()
