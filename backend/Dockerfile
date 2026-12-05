FROM python:3.12.16-slim-bookworm

ARG TARGETARCH
ARG SYFT_VERSION=1.57.2
ARG SYFT_SHA256_AMD64=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
ARG SYFT_SHA256_ARM64=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
ARG GRYPE_VERSION=0.122.1
ARG GRYPE_SHA256_AMD64=f1ba7e2917ee1395618de20a98da0aa7c0fb1788927797651047c50502a37538
ARG GRYPE_SHA256_ARM64=819e5be3d9516432fedb7b6b56df7306c3a16607606dfc05826eefbb00e471da
ARG GITLEAKS_VERSION=8.30.1
ARG GITLEAKS_SHA256_AMD64=551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
ARG GITLEAKS_SHA256_ARM64=e4a487ee7ccd7d3a7f7ec08657610aa3606637dab924210b3aee62570fb4b080
ARG TRIVY_VERSION=0.77.0
ARG TRIVY_SHA256_AMD64=c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6
ARG TRIVY_SHA256_ARM64=fd74c0251b136a68532f1cdbe38c3a52c2da1b4f11b0b81f643babfbc36ca595

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

RUN python -c "import hashlib, urllib.request; arch='${TARGETARCH}'; checksums={'amd64':'${SYFT_SHA256_AMD64}','arm64':'${SYFT_SHA256_ARM64}'}; filename=f'syft_${SYFT_VERSION}_linux_{arch}.tar.gz'; data=urllib.request.urlopen(f'https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/{filename}', timeout=60).read(); assert arch in checksums and hashlib.sha256(data).hexdigest() == checksums[arch], 'Syft archive checksum mismatch'; open('/tmp/syft.tar.gz','wb').write(data)" \
    && tar -xzf /tmp/syft.tar.gz -C /usr/local/bin syft \
    && rm /tmp/syft.tar.gz \
    && syft version

RUN python -c "import hashlib, urllib.request; arch='${TARGETARCH}'; checksums={'amd64':'${GRYPE_SHA256_AMD64}','arm64':'${GRYPE_SHA256_ARM64}'}; filename=f'grype_${GRYPE_VERSION}_linux_{arch}.tar.gz'; data=urllib.request.urlopen(f'https://github.com/anchore/grype/releases/download/v${GRYPE_VERSION}/{filename}', timeout=60).read(); assert arch in checksums and hashlib.sha256(data).hexdigest() == checksums[arch], 'Grype archive checksum mismatch'; open('/tmp/grype.tar.gz','wb').write(data)" \
    && tar --no-same-owner -xzf /tmp/grype.tar.gz -C /usr/local/bin grype \
    && rm /tmp/grype.tar.gz \
    && grype version

RUN python -c "import hashlib, urllib.request; arch='${TARGETARCH}'; architectures={'amd64':'x64','arm64':'arm64'}; checksums={'amd64':'${GITLEAKS_SHA256_AMD64}','arm64':'${GITLEAKS_SHA256_ARM64}'}; assert arch in architectures, 'Unsupported Gitleaks architecture'; filename=f'gitleaks_${GITLEAKS_VERSION}_linux_{architectures[arch]}.tar.gz'; data=urllib.request.urlopen(f'https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/{filename}', timeout=60).read(); assert hashlib.sha256(data).hexdigest() == checksums[arch], 'Gitleaks archive checksum mismatch'; open('/tmp/gitleaks.tar.gz','wb').write(data)" \
    && tar --no-same-owner -xzf /tmp/gitleaks.tar.gz -C /usr/local/bin gitleaks \
    && rm /tmp/gitleaks.tar.gz \
    && gitleaks version

RUN python -c "import hashlib, urllib.request; arch='${TARGETARCH}'; architectures={'amd64':'64bit','arm64':'ARM64'}; checksums={'amd64':'${TRIVY_SHA256_AMD64}','arm64':'${TRIVY_SHA256_ARM64}'}; assert arch in architectures, 'Unsupported Trivy architecture'; filename=f'trivy_${TRIVY_VERSION}_Linux-{architectures[arch]}.tar.gz'; data=urllib.request.urlopen(f'https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VERSION}/{filename}', timeout=60).read(); assert hashlib.sha256(data).hexdigest() == checksums[arch], 'Trivy archive checksum mismatch'; open('/tmp/trivy.tar.gz','wb').write(data)" \
    && tar --no-same-owner -xzf /tmp/trivy.tar.gz -C /usr/local/bin trivy \
    && rm /tmp/trivy.tar.gz \
    && trivy --version

WORKDIR /app

COPY backend/requirements.txt ./requirements.txt
RUN python -m pip install --no-cache-dir -r requirements.txt

COPY backend/ ./

RUN groupadd --gid 10001 sentinel \
    && useradd --uid 10001 --gid sentinel --create-home --home-dir /home/sentinel sentinel \
    && mkdir -p /var/lib/sentinel/artifacts /var/lib/sentinel/grype-cache \
    && chown -R sentinel:sentinel /var/lib/sentinel /home/sentinel

ENV HOME=/home/sentinel
USER sentinel

EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
