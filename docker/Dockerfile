# p4lang/p4c (p4c + BMv2 1.15.7 + Scapy + gRPC) plus the ML stack the
# collector/trainer need. Built once as int-ddos-lab:latest.
FROM p4lang/p4c:latest
RUN /root/p4-python-venv/bin/pip install --no-cache-dir \
        numpy pandas scikit-learn joblib
