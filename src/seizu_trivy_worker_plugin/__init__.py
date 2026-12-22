"""Scheduled Trivy scans of container images for Seizu, run by a separate worker image.

Seizu loads :data:`seizu_trivy_worker_plugin.plugin.PLUGIN`. The worker image
installs this package too, for ``payloads``, which imports only the standard
library. This module imports nothing: it is loaded with each of them, and with
``workflows`` in Temporal's workflow sandbox.
"""
