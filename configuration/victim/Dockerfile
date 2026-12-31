FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y \
    openssh-server \
    samba \
    && rm -rf /var/lib/apt/lists/*

RUN mkdir -p /run/sshd /srv/samba/share

RUN useradd -m -s /bin/bash labuser && \
    echo 'labuser:LabPass123!' | chpasswd

RUN printf '[global]\n   workgroup = WORKGROUP\n   security = user\n   map to guest = Bad User\n\n[share]\n   path = /srv/samba/share\n   browseable = yes\n   read only = no\n   valid users = labuser\n' > /etc/samba/smb.conf

RUN echo 'Lab SMB test file' > /srv/samba/share/test.txt && \
    chown -R labuser:labuser /srv/samba/share && \
    (echo 'LabPass123!'; echo 'LabPass123!') | smbpasswd -a -s labuser

EXPOSE 22 445

CMD service smbd start && service ssh start && tail -f /dev/null
