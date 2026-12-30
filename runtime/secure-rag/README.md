# Secure RAG

The default runtime path uses in-memory `SecureRag` (with
`policies/data-classification.yaml` loaded by `ControlPlane` when
present).

OpenFGA (`authorization-model.fga` and `adapters.openfga.check`) is an
**optional side path**—it is not called by `SecureRag` or `ControlPlane`
unless an adopting application deploys OpenFGA and wires the adapter in.
A failed or empty authorization result is a denial.
