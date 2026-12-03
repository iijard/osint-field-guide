# osint-guide in a container. Build:   docker build -t osint-guide .
# Create the output folder yourself and run as your own user, so the report can be written to it:
#   mkdir -p out
# Interactive org check (asks you to retype the domain):
#   docker run --rm -it --user "$(id -u):$(id -g)" -v "$PWD/out:/out" osint-guide self-audit org example.com --run --out /out
# Unattended (needs the DNS TXT consent record and the token in the environment, never on the command line):
#   docker run --rm --user "$(id -u):$(id -g)" -e OSINT_GUIDE_VERIFY_TOKEN -v "$PWD/out:/out" osint-guide self-audit org example.com --run --out /out
#
# The base image is pinned by digest so a moved tag cannot change what you run; Dependabot proposes updates.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

LABEL org.opencontainers.image.title="osint-guide" \
      org.opencontainers.image.description="OSINT field guide reader and self-audit of your own exposure" \
      org.opencontainers.image.source="https://github.com/iijarrett/osint-field-guide" \
      org.opencontainers.image.licenses="MIT"

ENV PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY osintguide ./osintguide
COPY data ./data
RUN pip install . && rm -rf /src

# Run as an ordinary user, never as root.
RUN useradd --create-home --uid 10001 --shell /usr/sbin/nologin auditor
USER 10001
WORKDIR /home/auditor

ENTRYPOINT ["osint-guide"]
CMD ["--help"]
