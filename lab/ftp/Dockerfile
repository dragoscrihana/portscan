# Current vsftpd from Alpine, no anonymous users. Runs in the foreground on 21.
FROM alpine:3.20
RUN apk add --no-cache vsftpd
EXPOSE 21
CMD ["vsftpd", "-obackground=NO", "-olisten=YES", "-olisten_ipv6=NO", "-oanonymous_enable=NO", "-oseccomp_sandbox=NO", "/etc/vsftpd/vsftpd.conf"]
