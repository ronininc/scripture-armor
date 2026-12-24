export async function activateArmor({ input, alreadyActive, verifyAccess, ensureIdentity, acceptTerms, migrateCredentials, recordFeed, recordActivation }) {
  if (alreadyActive) return { identity: null, access: null, migrated: 0, alreadyActive: true };
  if (input?.acceptTerms !== true || input?.confirmMigration !== true) throw new Error('activation requires terms and migration confirmation');
  const access = await verifyAccess(input);
  const identity = ensureIdentity();
  acceptTerms();
  const migration = migrateCredentials();
  recordFeed({ migrated: migration.imported.length });
  recordActivation(identity, access);
  return { identity, access, migrated: migration.imported.length };
}
