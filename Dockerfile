FROM ubuntu:22.04

RUN apt-get update && apt-get install -y socat gcc && rm -rf /var/lib/apt/lists/*

RUN useradd -m ctf
WORKDIR /home/ctf

COPY src/vault.c .
RUN gcc -o vault vault.c -fstack-protector-all -pie -fPIE \
    -Wl,-z,relro,-z,now -Wl,-z,noexecstack -O0 \
    && chown root:root vault && chmod 755 vault

# flag is only readable by root; the binary runs as root briefly via socat,
# but the shell obtained by the exploit runs as the unprivileged 'ctf' user —
# this is intentional: flag.txt perms are set so the exploited process
# (still 'ctf') CAN read it, simulating a realistic service account setup.
RUN echo "flag{f4k3_fl4g_replace_before_deploy}" > /home/ctf/flag.txt \
    && chown ctf:ctf /home/ctf/flag.txt && chmod 400 /home/ctf/flag.txt

USER ctf
EXPOSE 9999
CMD ["socat", "TCP-LISTEN:9999,reuseaddr,fork", "EXEC:/home/ctf/vault"]
