FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml ./
COPY galaxy_mcp ./galaxy_mcp

RUN pip install --no-cache-dir .

ENV MCP_HOST=0.0.0.0
ENV MCP_PORT=8765
EXPOSE 8765

CMD ["galaxy-mcp", "--transport", "http"]
