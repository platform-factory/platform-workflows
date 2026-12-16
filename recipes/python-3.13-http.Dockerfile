FROM python:3.13-slim-bookworm@sha256:f0fa218d5b06f9b9235024fa061cde2cb141f726de52134471053d2d9b5324a3
COPY server.py /app/server.py
USER 65532:65532
EXPOSE 8080
ENTRYPOINT ["python","-IBu","/app/server.py","--host","0.0.0.0"]
