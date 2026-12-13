# ledgergaurd
LedgerGuard ingests vendor invoices dropped into cloud object storage, enqueues reconciliation jobs on a cloud message queue, executes a deterministic 3-way match (Invoice vs. Purchase Order vs. Goods Receipt), and routes only genuine exceptions to a bounded AI agent.
