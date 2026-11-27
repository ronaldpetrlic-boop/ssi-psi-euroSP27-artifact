import requests
import json
import re
from basic_logger import logger
import sys

logger = logger.getLogger(__name__)

class WalletConnector():
    """Summary:
    Uses the issuer-API, verifier-API and the wallet-API of the walt.id Community Stack:
    https://docs.walt.id/community-stack/home

    Full programatical access to all actions such as selective disclosure of claims during a presentation request
    is only available by using the Enterprise Stack.
    Actions like selective disclosure SHOULD be handled by a wallet but will be implemented by the PSI-agent in this prototype version.
    """

    def __init__(self, my_wallet_id, my_wallet_host_addr) -> None:
      
        # some initial config parameters.
        # in production a secure keystore MUST be used instead of a file to store the private JWK.
        # keystore key (public and private) can be exported from walt.id (http://localhost:7104/) dev version under section "Keys".
        self.WALTID_PATH = "./example-secrets/"
        self.KEYSTORE_PATH = "./example-secrets/keystore_signing_key.json"
        self.my_wallet_id = my_wallet_id
        
        self.my_wallet_host_addr = my_wallet_host_addr
        
        # connect to wallet by retrieving bearer token with username and password of the walt.id wallet.
        self.BEARER_TOKEN = ""
        self._connect_to_walt_id()

    # helper function to connect to wallet by retrieving a bearer token
    # with username and password to authorize against the REST API of walt.id.
    def _connect_to_walt_id(self):

        # TODO: Not secure! Keep in wallet or use secure key store.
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

    def create_key_and_did(self):
        headers = {
            "Authorization": f"Bearer {self.BEARER_TOKEN}", 
            "Content-Type": "application/json", 
            "accept":"application/json"
            }
        url = f"http://{self.my_wallet_host_addr}:7002/onboard/issuer"
        data = {
      "key": {
        "backend": "jwk",
        "keyType": "Ed25519"
      },
      "did": {
        "method": "key"
      }
    }
        res = requests.post(url=url, headers=headers, json=data)
        logger.debug(f"Created Key and DID: {res.content}")
        with open(self.KEYSTORE_PATH, "wb") as f:
            f.write(res.content)

    # retrieve the available DIDs from the wallet.
    # used to enable the peers to select a specific DID for peer-to-peer interaction.
    def get_dids_from_wallet(self):
        headers = {
            "Authorization": f"Bearer {self.BEARER_TOKEN}", 
            "accept": "application/json",
            "Content-Type": "application/json"
        }
        url = f"http://{self.my_wallet_host_addr}:7001/wallet-api/wallet/{self.my_wallet_id}/dids"
  
        res = requests.get(url=url, headers=headers)
        if(res.status_code == 200):
            logger.debug(f"Got the following DIDs from wallet: {res.json}")
            content = json.loads(res.content)
            return content
        else:
            return []
    
    # not required, as diddoc will be also sent with: get_dids_from_wallet
    def get_did_doc(self, did):
        headers = {
            "Authorization": f"Bearer {self.BEARER_TOKEN}",
            "accept": "application/json",
            "Content-Type": "application/json"
        }
        url = f"http://{self.my_wallet_host_addr}:7001/wallet-api/wallet/{self.my_wallet_id}/dids/{did}"
  
        res = requests.get(url=url, headers=headers)
        if(res.status_code == 200):
            logger.debug(f"Got the following DID-Doc for DID({did}): {res.json}")
            content = json.loads(res.content)
            return content
        else:
            return {}

    def _get_key_from_keystore(self):
        with open(self.KEYSTORE_PATH, "rb") as f:
            key = f.read()
        
        logger.debug(f"Read key from {self.KEYSTORE_PATH}: {key} ")
        return key

    # TODO: Definition which disclosures should be revealed, must be done in the agent and handed over to the wallet.
    # Select SD-JWT for presentation.
    def verifiy_and_present_sdjwt(self):
        headers = {
            "Authorization": f"Bearer {self.BEARER_TOKEN}",
            "Content-Type": "application/json",
            "accept":"*/*"
            }
        url = f"http://{self.my_wallet_host_addr}:7003/openid4vc/verify"

        data = {
      "request_credentials": [
        {
          "format": "vc+sd-jwt",
          "vct": "IdentityCredential" # verifiable credential type. walt.id supports several more types.
        }
      ]
    }

        res = requests.post(url=url, headers=headers, json=data)
        logger.debug(f"Presentation request URL: {res.text}")
        return res.text

    # request presentation from the provided presentation request URL.
    def request_presentation(self, request_url):

        presentation_definition_uri = re.findall("(?<=presentation_definition_uri=)[^&]+(?=&)", request_url)[0]
        logger.debug(f"Presentation definition URI: {presentation_definition_uri}")
        presentation_definition_schema = requests.get(url=presentation_definition_uri)
        logger.debug(f"Presentation definition schema: {presentation_definition_schema}")

        headers = {
            "Authorization": f"Bearer {self.BEARER_TOKEN}",
            "Content-Type": "application/json",
            "accept":"*/*"
            }
        url = f"http://{self.my_wallet_host_addr}:7001/wallet-api/wallet/{self.my_wallet_id}/exchange/matchCredentialsForPresentationDefinition"
        data = json.loads(presentation_definition_schema.text)
        res = requests.post(url=url, headers=headers, json=data)

        return json.loads(res.text)
