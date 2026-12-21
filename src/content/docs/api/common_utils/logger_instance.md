---
title: mscp.common_utils.logger_instance
description: "Singleton `loguru` logger used throughout mSCP."
sidebar:
  order: 1
  label: logger_instance
---

<div class="api-source not-content"><div class="api-source-file"><span class="api-source-label">Source</span><code class="api-source-path"><span>src/mscp/common_utils/</span><strong>logger_instance.py</strong></code></div><a class="api-source-link" href="https://github.com/usnistgov/macos_security/blob/main/src/mscp/common_utils/logger_instance.py">View on GitHub</a></div>

Singleton `loguru` logger used throughout mSCP.

Imports the global `loguru` logger, removes its default sink (so log
output isn't emitted until `set_logger` is called), and re-exports it
as `logger`.
