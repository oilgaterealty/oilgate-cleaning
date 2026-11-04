# Required immutable, reviewed Python image reference supplied at authorized build.
# No guessed tag/digest and no latest default. No image has been built or deployed.
ARG PYTHON_IMAGE
FROM ${PYTHON_IMAGE}
ARG PYTHON_IMAGE
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1 CLEANING_MODE=production
WORKDIR /app
RUN IMAGE_REF="${PYTHON_IMAGE}" python -c "import os,re; assert re.fullmatch(r'.+@sha256:[a-f0-9]{64}',os.environ.get('IMAGE_REF',''))"
COPY requirements.lock /app/requirements.lock
RUN python -m pip install --no-cache-dir --no-deps -r requirements.lock \
    && groupadd --gid 1001 cleaning \
    && useradd --uid 1001 --gid 1001 --no-create-home cleaning \
    && mkdir -p /app/.state && chown 1001:1001 /app/.state
COPY --chown=1001:1001 backend /app/backend
COPY --chown=1001:1001 public /app/public
COPY --chown=1001:1001 staff /app/staff
COPY --chown=1001:1001 management /app/management
USER 1001:1001
# No EXPOSE/ports or off-loopback bind. Production startup is fail-closed until
# approved platform/repository activation; container start is not release proof.
HEALTHCHECK --interval=30s --timeout=3s --start-period=10s --retries=3 \
 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8174/live', timeout=2)" || exit 1
CMD ["python", "-m", "backend.asgi"]
