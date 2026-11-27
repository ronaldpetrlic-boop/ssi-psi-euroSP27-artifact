import logging
import sys

# configure a basic logger for all the agent's modules.

logger = logging
logger.basicConfig(level="DEBUG", stream=sys.stdout, format=f"%(asctime)s %(levelname)s %(name)s : %(message)s")
