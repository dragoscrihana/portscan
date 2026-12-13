# OpenSSH from Alpine 3.18 (9.3p2). Only listens on 22: password and root logins are disabled.
FROM alpine:3.18
RUN apk add --no-cache openssh-server \
 && ssh-keygen -A \
 && printf 'PasswordAuthentication no\nPermitRootLogin no\nKbdInteractiveAuthentication no\n' >> /etc/ssh/sshd_config
EXPOSE 22
CMD ["/usr/sbin/sshd", "-D", "-e"]
