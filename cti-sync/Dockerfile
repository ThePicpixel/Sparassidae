FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml ./
COPY cti_sync/ ./cti_sync/
RUN pip install --no-cache-dir . \
 && useradd --uid 10001 --no-create-home --shell /usr/sbin/nologin cti \
 && mkdir /state && chown 10001:10001 /state
USER 10001
VOLUME /state
ENTRYPOINT ["cti-sync"]
CMD ["run"]
