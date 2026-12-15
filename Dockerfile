FROM python:3.12-slim

WORKDIR /app
COPY pyproject.toml requirements.txt server.py ./
COPY galaxy_mcp ./galaxy_mcp

RUN pip install --no-cache-dir .

ENV MCP_HOST=0.0.0.0
EXPOSE 8765

CMD ["galaxy-mcp", "--transport", "http"]
