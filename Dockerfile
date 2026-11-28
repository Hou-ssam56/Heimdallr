# Heimdallr image: Kali tools + the Python package.
# Build:  docker build -t easm .
# Run:    docker run --rm -t -v "$HOME/easm/data:/data" easm vulnweb.com --runs /data/runs
#         (-t gives colors; leave it out when another program, such as n8n, reads the output)
FROM kalilinux/kali-rolling

RUN apt-get update \
 && apt-get install -y --no-install-recommends python3 graphviz subfinder amass httpx-toolkit ca-certificates \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY heimdallr /app/heimdallr
ENV PYTHONPATH=/app PYTHONUNBUFFERED=1

ENTRYPOINT ["python3", "-m", "heimdallr"]
CMD ["--help"]
