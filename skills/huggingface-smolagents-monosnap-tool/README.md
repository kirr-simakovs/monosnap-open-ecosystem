# Monosnap Visual Eyes for Hugging Face `smolagents`

Drop-in Zero-Trust tool giving Hugging Face `smolagents` (`CodeAgent` / `ToolCallingAgent`) safe visual capture context with mandatory local secret redaction before any token hits an LLM endpoint.

```python
from smolagents import CodeAgent, HfApiModel
from monosnap_smolagent_tool import MonosnapVisualEyesTool

tool = MonosnapVisualEyesTool("/Users/you/Pictures/Monosnap")
# Wraps monosnap-mcp v1.0.4: 0 sockets, openat(O_NOFOLLOW), pre-LLM DLP
```

- **Homepage**: https://monosnap.ai/mcp/ · https://monosnap.ai/room/
- **Author**: Kirr Simakovs · [LinkedIn](https://www.linkedin.com/in/kirr-simakovs-364a69190/) · [FractalOps.ai](https://fractalops.ai)
