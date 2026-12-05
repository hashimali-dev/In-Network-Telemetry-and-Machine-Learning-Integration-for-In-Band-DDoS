# int-ddos-lab plus TensorFlow (CPU) for the Bi-LSTM stage-2 model.
FROM int-ddos-lab:latest
RUN /root/p4-python-venv/bin/pip install --no-cache-dir "tensorflow-cpu==2.20.*"
