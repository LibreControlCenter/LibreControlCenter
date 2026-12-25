# Using the page

For whoever looks after a network with LibreControlCenter, mostly from a phone. How
to set the controller up and keep it running is in [operating.md](operating.md), and
what it keeps about people in [privacy.md](privacy.md). Names in quotes are written
like that on the page.

## How it works

You change what the network should be. Nothing reaches the devices yet: a bar at the
bottom says how many changes are not applied yet. "See what changes" shows them,
"Apply" sends them.

While the devices take the changes, each one checks by itself whether the network
still works: every network gives out addresses, names resolve, the internet is
there, the controller reaches it. If not, the device goes back to how it was, also
after a power cut. A wrong change costs a minute or two.

A few things take effect at once, without "Apply": pausing or banning a client,
letting a new one in, and logins for the Wi-Fi.

On a phone, "Menu" at the bottom has all pages, and the search there finds every
client, setting and page. It knows other words too, such as "vlan" or "dyndns". Pull
a page down to read everything again.

The page also speaks German: "Appearance", then "Language". The choice counts for this
browser only, and the names in this guide are the English ones.

## Every day

### Somebody new wants in

If the network asks first, the "Overview" shows the new client. Open it, give it a
name, and "Allow" it. Whether a network lets strangers in, waits for you or keeps
them out is under "Blocked", per network.

### A visitor needs the Wi-Fi

Open the Wi-Fi of the visitors under "Wi-Fi" and show the QR code. With "Individual
passwords" a visitor gets one of their own, with an end date. Taking it back puts
out only that one person.

### Guests should accept something first

Open their network under "Networks", "Welcome page". Whoever joins sees your text
before the internet, or has to type in a voucher. Vouchers are made there, run from
their first use, and can be taken back. A television cannot show such a page: add it
as a client, and it is let through.

### A child has had enough internet

Open the client: "Pause, disconnect, ban" stops it now. "Internet schedule" sets the
hours, "Speed and time limits" sets how fast and how many minutes a day. For several
devices of one person make a group under "Clients", "Groups", and set it there once.

### Something should never call home

Open the client, "Firewall access", and take the internet away from it. For all of a
kind, put them into a network of their own and set that network under "Rules".

### Too many ads

"DNS filter", switch "Ad and tracker blocking" on and add one list. If a page stops
working, find its name under "Most queried" and allow it.

## Setting things up

### A new network

"Networks", "Add network". It needs a name and an address range. Then a Wi-Fi for it
("Add Wi-Fi") or a port on a device ("Devices", the device, its ports). At first it
reaches nothing but what you allow under "Rules".

### A socket in a room with visitors

"Devices", the device, the port, switch "Only after a login" on. Whoever plugs in
signs in with a name and password or a certificate from "Users and certificates",
and lands in the network that belongs to them. "Without a login" is the network
for everything else, or none. The router notices when the cable is pulled, and asks
the next one again.

It is one device a port: with a small switch behind it, everybody there is in as soon
as one has signed in. Many printers and televisions cannot sign in; give them a port
without it. Try it at a port you do not need yourself.

### Who may reach whom

"Rules", "Access" shows for each network what it reaches. Tap a line to change it.
What does not fit there is a rule of its own under "All rules"; the first rule that
fits decides. "Test" says for one client and one address whether it gets through,
and which rule decides that.

### Something inside has to be reached from outside

Better use the VPN: "VPN", "Remote access VPN", then a QR code for each phone. If it
has to be open for everybody, "Port forwards". A camera or a storage box does not
belong there.

### Two houses or offices

"VPN", "Other sites".

### The internet itself

"Internet" has the line, a "Second line" that takes over, or with "Use both" has
its share all the time, "Traffic shaping (SQM)" against stuttering calls while somebody uploads, and "Dynamic DNS". With shaping
on, "Priority" lets calls and chosen clients go first, or last, while the line is full.

### If the router fails

An access point that runs all the time can take its place. It needs a second cable, to
the modem or to the box in front of the router. Under "If the router fails" choose it and
the port of that cable, then "Apply". It takes over after 20 seconds without an answer,
which takes about a minute in all, with the same addresses, rules and Wi-Fis. Connections
that were open break once. When the router answers again, it goes back to being an access
point by itself. The overview says so while it lasts, and "Events" keeps when it was.

To try it, pull the router's plug, wait a minute, and open a page.

### One more access point or switch

Put OpenWrt on it and plug it in where the controller reaches it at the address it
comes with, usually 192.168.1.1. Then "Add device" under "Devices". It is set up
with the networks and Wi-Fis of the site, restarts, and answers at its new address.
One "Apply" more, and it is done.

Where no cable leads to, switch on "Access points without a cable" under "Wi-Fi" while
it still hangs on one, apply, and carry it to its place. The same page says who hears
whom, and how well. Changes to that link go to all of them at once; if one does not
come back, all of them keep what they had.

## When something does not work

### One client has no internet

Open it. At the top is the way it takes: Wi-Fi or cable, device, port. Is it paused,
banned, or in the wrong network? "Firewall log" shows what the firewall refused,
with the rule. Tap a line there to allow it.

"Device log" tells in sentences what the devices noticed: who joined or left which
Wi-Fi, a wrong password, who logged in to a device. Tap a line for what the device
wrote, word for word. "Needs a look" shows only what went wrong, "Routine lines" also
what is left out otherwise.

### One client has bad Wi-Fi

The client shows its signal over time. Below -75 dBm it is too far from the access
point. "Radios and channels" scans for other Wi-Fis and says which channel is
better.

### Nobody has internet

The "Overview" says whether the line is down, and "Events" since when. If the line
is up, look at "Events" for the last change, and take it back under "Configuration
history".

### A change made it worse

"Configuration history", the state before it, restore, "Apply".

### Something under "What needs doing"

Each line there is a device and what was noticed about it, the surest first. Tap it to see how
that is known, what else it can be, and what to do:

- "Isolate" cuts the device off from everybody for a time and ends by itself.
- "Fine here" is for what is meant to be like that. It is counted from then on, without a message.
- "Done" puts it away. If it happens again, it is back.

Below that stands what is looked for, and whether it works. "Test the detection" tries it with a
harmless request. What is looked for is chosen under "Blocked", "Detection".

### A camera or a plug should reach only what it needs

Its page, "Only what it needs", "Watch it for 14 days". It is noted which names it looks up and
whom it reaches. After that the same page lists what it needed: "Take these rules", "Apply", and
everything else is refused to it. What it does only once a year is not in the list, so if
something stops working later, allow that at its rules. "Dangerous names" and "Connections" have
to be on under "Blocked", "Detection".

### "Malware traffic" or "Attack on" in the log

The router found something it knows, under "Blocked", "Known attacks". Tap it to see
which address was at the other end and what the attack is.

It looks for some 700 attacks with the free rules, and for some 20,000 with a key from
snort.org (an account is free). "Also between your networks" looks at what your devices send
from one of your networks to another, too.

- "Malware traffic at" one of your devices: ban it, or unplug it, until somebody has
  looked at it. A phone or computer needs a scan, a camera or television new software.
- "Attack on" a device: somebody outside tried something. That is only possible where a
  port forward leads in. Is that forward still needed, and is the program up to date?
- It is wrong, and the device is fine: "Do not look for it".

A message can also say that a device of yours wanted to reach an address on a blocklist. The
threat blocking stopped it on the way there. Once can be a link or an
advertisement. Again and again it is a program on the device: treat it like malware.

Whoever fails to log in to the router three times is on the threat blocking's own list for
24 hours. It only counts on the internet side: a device of yours still gets to the router.
You get a message about it instead ("Logins"), and can ban the device.

### The controller itself is off

The network goes on without it. Only changes, history and new logins wait.

### A device does not answer

Look at its power and its cable first. Its page has "Diagnostics" with its log and a
restart, if it still answers at all.

### An access point is stolen

Open it under "Devices" and say so there. Everything it knew gets new in one go:
passwords, certificates, keys.

## With several people

Under "Accounts" everybody gets an account of their own. There are three roles:
"Only look", "Everyday" (clients, bans, logins, no firewall) and "Everything".
"Second person" makes somebody else agree before changes go out. Who changed what is
in the "Configuration history".

## Once, and then from time to time

- "Notifications": where messages go, and which. Try it with the button there.
- "Backup": an encrypted file, stored somewhere else. Its password belongs in a
  safe place, because nobody can open the file without it.
- "Network on paper": print it for the day the controller is gone.
- "Report for help": a file for whoever helps you, without names, addresses and
  passwords. It is shown before you save it.
- New firmware is told on the "Overview". One device at a time, and the gateway when
  nobody needs the internet.
