// Read-only entitlement integration. No account or network call on import.
import {verifyArmorEntitlement} from './entitlement-client.mjs';
import {createMembershipGate} from './firewall-core.mjs';
export function armorFirewallMembership() {
  return createMembershipGate({verify:verifyArmorEntitlement});
}
