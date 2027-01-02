# Setup for one server

[The main readme](../../README.md#run-it) explains the first setup.

## Replace the keys that sign outgoing mail

Do this if someone may have copied the keys. Mail stops briefly in steps 1 and 3.

1. Go to this folder on the server and make new keys.

   ```sh
   cd deploy/compose
   ./apply-config.sh add-signing-keys
   ```

2. Add the TXT records it prints to your DNS, and check that they answer.
3. Switch to the new keys.

   ```sh
   ./apply-config.sh use-signing-keys
   ```

4. Delete the old DNS records it names.
