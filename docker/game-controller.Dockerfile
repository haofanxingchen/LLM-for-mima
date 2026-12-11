ARG PYTHON_IMAGE=python:3.12-slim
FROM ${PYTHON_IMAGE}

WORKDIR /app
COPY src /app/src

# The controller imports the cipher package; AES/DES/Hash adapters need
# PyCryptodome and Camellia needs `cryptography`.
RUN pip install --no-cache-dir pycryptodome cryptography

ENV PYTHONPATH=/app/src
ENV PYTHONUNBUFFERED=1
EXPOSE 8765

# The controller only needs the pure-Python cipher implementations; it does
# not need OR-Tools/PySAT/Flask.  Keep the image small and deterministic.
CMD ["python", "-m", "symagent.game_controller", "--host", "0.0.0.0", "--port", "8765"]
