---
title: mscp.common_utils.spinner_utils
description: "Verbosity-aware wrapper around `yaspin`'s `inject_spinner`."
sidebar:
  order: 1
  label: spinner_utils
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/common_utils/</span><strong>spinner_utils.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/common_utils/spinner_utils.py">View on GitHub</a></div>

Verbosity-aware wrapper around `yaspin`'s `inject_spinner`.

When verbose logging is active, log lines and a spinner clobber each
other in the terminal. `conditional_inject_spinner` injects the spinner
only when `logging_config.verbose_logging` and
`logging_config.suppress_spinner` are both false; otherwise it runs
the wrapped function with a no-op shim so calls like `sp.ok()` and
`sp.text =` are silently swallowed.


## Functions

### conditional_inject_spinner

```python
conditional_inject_spinner(**spinner_kwargs)
```

Decorator factory that injects a `yaspin` spinner only when quiet.

Behaves like `yaspin.inject_spinner` (the spinner is started before
the wrapped call and stopped after), but passes a no-op shim instead
when `logging_config.verbose_logging` or `logging_config.suppress_spinner`
is true, so calls like `sp.ok()` and `sp.text =` inside the wrapped
function produce no output.

**Args**

- **`**spinner_kwargs`** — Keyword arguments forwarded to `yaspin()` to configure the spinner (e.g. `text=...`, `color=...`).

**Returns**

- **`Callable`** — A decorator that wraps a function so it runs with a (possibly inert) spinner injected as its first argument.
