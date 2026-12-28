# LangGraph

Wrap each tool node with the kit gateway before the graph can call it.

```python
from enterprise_ai_security import govern

safe_lookup = govern(
    lookup_invoice,
    policy="policies/tool-allowlist.yaml",
    issuer=issuer,
    token=session_token,
    tool_name="get_invoice",
)
```

Do not give the graph the unwrapped tool.
