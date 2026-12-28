# Model gateway

`ModelGateway` allowlists model IDs, denies Claude and Anthropic
identifiers, wraps untrusted documents, and inspects output for
secrets.

`agentgateway.yaml` is a deployment template for operators who run
Agentgateway in front of model traffic.
