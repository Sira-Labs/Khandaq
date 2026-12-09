# ModelAudit adapter image (spec 040). Pins ModelAudit and everything it installs to EXACT
# versions (ADR-0001), from requirements.txt.
FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 PIP_NO_CACHE_DIR=1
COPY requirements.txt /tmp/requirements.txt
RUN pip install -r /tmp/requirements.txt && rm /tmp/requirements.txt
COPY wrap.py /usr/local/bin/wrap.py
RUN chmod +x /usr/local/bin/wrap.py
ENTRYPOINT ["python", "/usr/local/bin/wrap.py"]
