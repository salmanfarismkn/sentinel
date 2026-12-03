FROM python:3.12.4-slim

ARG TARGETARCH
ARG SYFT_VERSION=1.57.2
ARG SYFT_SHA256_AMD64=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
ARG SYFT_SHA256_ARM64=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

RUN python -c "import hashlib, urllib.request; arch='${TARGETARCH}'; checksums={'amd64':'${SYFT_SHA256_AMD64}','arm64':'${SYFT_SHA256_ARM64}'}; filename=f'syft_${SYFT_VERSION}_linux_{arch}.tar.gz'; data=urllib.request.urlopen(f'https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/{filename}', timeout=60).read(); assert arch in checksums and hashlib.sha256(data).hexdigest() == checksums[arch], 'Syft archive checksum mismatch'; open('/tmp/syft.tar.gz','wb').write(data)" \
    && tar -xzf /tmp/syft.tar.gz -C /usr/local/bin syft \
    && rm /tmp/syft.tar.gz \
    && syft version

WORKDIR /app

COPY backend/requirements.txt ./requirements.txt
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY backend/ ./

RUN groupadd --system --gid 10001 sentinel \
    && useradd --system --uid 10001 --gid sentinel --create-home --home-dir /home/sentinel sentinel \
    && mkdir -p /var/lib/sentinel/artifacts \
    && chown -R sentinel:sentinel /var/lib/sentinel /home/sentinel

ENV HOME=/home/sentinel
USER sentinel

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
