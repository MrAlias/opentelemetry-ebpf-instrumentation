FROM python:3.14-slim-trixie@sha256:6d1ef73b35eb9aa9e2e268517bc82e2e8ec7a74dbac397b46c70b020331084d0

RUN useradd --no-create-home --uid 10001 demo
WORKDIR /app
COPY *.py ./
USER demo
EXPOSE 18089
ENTRYPOINT ["python", "server.py"]
