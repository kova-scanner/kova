FROM python:3.12-slim AS builder
WORKDIR /build
COPY pyproject.toml README.md LICENSE ./
COPY src/ ./src/
RUN python -m pip wheel --no-cache-dir --wheel-dir=/wheels .

FROM python:3.12-slim
RUN --mount=type=bind,from=builder,source=/wheels,target=/wheels \
    python -m pip install --no-cache-dir --no-index --find-links=/wheels /wheels/kova_security-*.whl && \
    python -m pip check && kova version && kova rules list >/dev/null
RUN useradd --create-home --uid 10001 kova && mkdir /reports /code && chown kova /reports
USER kova
WORKDIR /reports
ENTRYPOINT ["kova"]
CMD ["scan", "/code", "--offline", "--format", "table,json,sarif"]
