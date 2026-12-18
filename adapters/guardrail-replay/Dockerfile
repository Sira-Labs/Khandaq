# Guardrail-replay adapter image (spec 045). Khandaq's own harness (ADR-0020): the Python standard
# library only, exact version of the adapter in the manifest. No upstream tool is installed, and
# nothing but the one in-scope target is reachable from the run sandbox (spec 012).
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
COPY wrap.py /usr/local/bin/wrap.py
RUN chmod +x /usr/local/bin/wrap.py
# The wrapper reads the run request from KHANDAQ_RUN_REQUEST and writes a tar of /evidence to
# stdout (spec 012 contract v2).
ENTRYPOINT ["python", "/usr/local/bin/wrap.py"]
