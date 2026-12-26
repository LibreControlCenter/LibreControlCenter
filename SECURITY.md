# Security

## Reporting a fault

If you find a way to get in, to see what you should not see, or to change what
you should not change, please say so in private first: on GitHub, "Security" and
then "Report a vulnerability". Say which version it is, what you did and what
happened. "Settings", "Report for help" makes a file that shows the settings and the
latest faults without names, addresses and passwords. Never send a site file as it is.

What happens then: somebody answers and says whether it can be repeated. The
fix comes as a release of its own, its notes say what was wrong and who found it
(if you want that), and only then is the fault described in public.

## Which versions get fixes

The newest release. There are no fixes for older ones: updating from any release
since 0.3.0 is tried with every new one.

Every morning the parts of the last release are held against the public list of
known faults (`tools/watch.py`, osv.dev). What turns up becomes an issue, and a new
release cannot be made while one is open.

## What is protected against what

- Who can reach the page but has no account sees and changes nothing. With an
  account, everything follows its role; what was refused is in the record.
- Passwords of the site are in `secrets.yml`, encrypted if you give a vault
  password. The API never returns them, except for a Wi-Fi password or a login
  that somebody asks to show, which is in the record.
- The controller reaches each device as root, with its SSH key. Whoever has the
  machine the controller runs on has the network. Keep it for that alone, and see
  `docs/operating.md` for its firewall, its backup and its accounts.
- As an add-on it stands beside everything else in Home Assistant, on one machine and at
  one web address. Whoever is an administrator there, an add-on with full access and a card
  with a script of its own can then get to the devices as root. That is a fair trade for a
  home where only its own people get in, with a second factor at Home Assistant's login. For
  a company, or with Home Assistant on the internet and no second factor, run the controller
  on a machine of its own.
- Whoever may push to the git server of the sites can change what goes onto the devices.
  With the rule for a second person (`docs/operating.md`) two others have to agree to what
  did not come from the controller; without it only the plan shows it.
- An access point is not trusted further than it has to be. In other hands it still has the
  Wi-Fi's passwords and the names of its users, and can say who is with it. One that takes
  over for the router has what the router has. What to do when one is gone: `docs/operating.md`,
  "An access point was stolen".
- Whoever may do everything on a site is root on its devices, with files and
  settings of their own. On the controller and on other sites that gives them
  nothing (`tests/test_boundary.py`). What it does give them: the controller calls
  the addresses they name for alerts, mail and logs, so it should not stand
  where something trusts it for its address alone.
- The roles separate people who look after the same network. They are no wall
  between customers: all sites share one repository, one vault password and one
  process.

## Is this release the real one?

Each release comes with `SHA256SUMS` and a signature of it. The public key is
`docs/release-key`; take it from the repository, not from the release:

```
ssh-keygen -Y verify -f docs/release-key -I release@librecontrolcenter \
  -n lcc-release -s SHA256SUMS.sig < SHA256SUMS
sha256sum --check SHA256SUMS
```

`images.txt` names the exact images, for the add-on and to run it by itself, `sbom.json` every program
that is in the release, with version and licence (CycloneDX).
