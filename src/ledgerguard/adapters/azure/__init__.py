"""Azure adapters (azure-storage-blob, azure-storage-queue, azure-keyvault-secrets)."""

from ledgerguard.adapters.azure.blob_store import AzureBlobObjectStore
from ledgerguard.adapters.azure.keyvault_or_local import build_azure_secret_store
from ledgerguard.adapters.azure.queue_store import AzureQueueMessageQueue

__all__ = ["AzureBlobObjectStore", "AzureQueueMessageQueue", "build_azure_secret_store"]
