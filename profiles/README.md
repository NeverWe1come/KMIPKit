# Server profiles

What each server product, at each version, needs from a client beyond what
KMIP says: the settings that make a connection work with it, each with the
reason. One directory per product; `cargo xtask codegen` turns each into a
function of `kmipkit::profiles`, named after the directory with `_` for `-`
(`cosmian-kms/` is `profiles::cosmian_kms(version)`). See
[`docs/profiles.md`](../docs/profiles.md) for how they are used, and
[decision 0022](../docs/decisions/0022-server-profiles-and-settings-precedence.md)
for why.

| File | Columns |
|---|---|
| `profile.csv` | `product` (its name, as people say it), `vendor` (a directory of [`vendors/`](../vendors/README.md) whose tables the connection is told, or empty), `versions` (the versions of the product the profile was prepared for, separated by spaces), `source` (where what it says was measured). One row. |
| `settings.csv` | `setting`, `value`, `since`, `until`, then the note: `date`, `change`, `reason`, `standard`, `tested`. One row per setting and range of versions. |

- `setting` is the name of a setting of the client, and `value` one of its
  values, both in `snake_case`: `mask_names` and `number` for
  `MaskNames::Number`. The generator knows them all (`tag_names`,
  `enumeration_names`, `mask_names`, `extension_names`, `json_numbers`,
  `json_date_times`, `structure_types`, `xml_namespace`, `text_reading`,
  `unreadable_attributes`, `negotiation`) and refuses any other.
- `since` is the first version of the product that needs the row, and is
  required; `until` is the last one, empty while the newest still does. Two
  rows may not set the same setting for one version.
- The note is the `INTEROP` note of [`docs/interop.md`](../docs/interop.md#marking-code-written-for-a-server),
  every field required: when it was seen, what the setting changes, what the
  server does, what the standard says, and a test that runs without the
  server. The server is the profile's product, at the row's versions.
- A row may say what the default already does (`text_reading` is `lenient`
  for Cosmian KMS): the profile then keeps working if the default changes,
  and says why the server needs it.

A version not in `versions` is an error of the function, never a guess:
adding one is measuring it (with [`verifications/`](../verifications/README.md))
and adding it here, with an `until` on the rows it no longer needs.
