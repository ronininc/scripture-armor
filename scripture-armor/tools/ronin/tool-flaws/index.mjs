// Every named tool's own flaw checks. reader.mjs says how a check is written.
import { FORMAT_CLASSES } from '../format-flaws/format-flaws.mjs';
import * as activeDirectory from './families/active-directory.mjs';
import * as windows from './families/windows.mjs';
import * as agentsAndPeople from './families/agents-and-people.mjs';
import * as cloudAndSupply from './families/cloud-and-supply.mjs';
import * as webAccess from './families/web-access.mjs';
import * as webCodeAndCrypto from './families/web-code-and-crypto.mjs';
import * as hostsAndContainers from './families/hosts-and-containers.mjs';
import * as networks from './families/networks.mjs';
import * as devicesAndIndustry from './families/devices-and-industry.mjs';

export const FAMILIES = Object.freeze({ 'active-directory': activeDirectory, windows, 'agents-and-people': agentsAndPeople, 'cloud-and-supply': cloudAndSupply, 'web-access': webAccess, 'web-code-and-crypto': webCodeAndCrypto, 'hosts-and-containers': hostsAndContainers, networks, 'devices-and-industry': devicesAndIndustry });
const all = (part) => Object.freeze(Object.assign({}, ...Object.values(FAMILIES).map((f) => f[part])));
/** tool id -> its checks */
export const CHECKS = all('checks');
/** flaw class -> { title, cwe, cvss, how someone gets in } */
export const CLASS_INFO = Object.freeze({ ...all('classes'), ...FORMAT_CLASSES });
export const checksFor = (id) => CHECKS[id] ?? [];
