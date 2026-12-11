"""Per-tab help for the Guide, one entry per device-tab slug.

This is where the grey paragraph that used to sit under every tab bar went.
It was not deleted: it moved somewhere it can be longer, illustrated and
numbered, and read once when someone is stuck rather than skimmed past on
every single visit. The "?" button on each tab links straight to its anchor
here.

`steps` carries the weight. Someone who clicks "?" is stuck and wants to know
what to DO — a paragraph describing what a tab is *for* has never got anybody
unstuck. `warn` is the subset of the old on-page hints that stayed on the tab
as well, because a warning is only useful at the moment of action.

`art` names a function in guide_art, or None. Most tabs do not get a picture:
a diagram of a form is just a worse form. They go where the *mechanism* is
invisible — which way a tunnel dials, why the lower distance wins.
"""
from __future__ import annotations

TABS = [
    {"slug": "overview", "title": "Overview", "art": None,
     "what": "The router's health at a glance: CPU, memory, temperature, "
             "uptime, its internet lines and what they are carrying. "
             "Read-only — nothing here changes the router.",
     "steps": ["Check the gauges for anything red.",
               "Look at the WAN strip to see which line is carrying traffic.",
               "Scroll down for live throughput graphs and the router's own "
               "facts — model, RouterOS version, serial number."],
     "warn": ""},

    {"slug": "provision", "title": "Provision — adding a router",
     "art": "dial_home",
     "what": "Generates a ready-to-paste RouterOS script that creates the "
             "monitoring login and dials this router home to the hub over "
             "WireGuard. You never need a public IP or a port forward at the "
             "site.",
     "steps": ["Click <b>Generate script</b>.",
               "Copy the one-line command. The full script stays folded "
               "underneath if you ever need to read it.",
               "Open the router in Winbox or WebFig, go to <b>New Terminal</b>, "
               "paste it and press Enter.",
               "Wait about a minute, then click <b>Test connection</b> here. "
               "It should go green.",
               "<b>A router another company already connected?</b> The script "
               "checks first. It leaves their connection and their login "
               "exactly as they are, adds your own login, and shares the "
               "connection. They get an email naming your company, and "
               "neither of you can remove the other's login or the "
               "connection. If they remove the router from their account, "
               "the connection passes to yours. Both of you can then change "
               "its settings, so agree who changes what &mdash; and for "
               "someone who only needs to watch a router, use "
               "<b>Share</b> instead."],
     "warn": "If the test fails, the usual cause is the paste being cut short. "
             "Paste it again in one go — a half-run script leaves the router "
             "with a login but no tunnel."},

    {"slug": "routes", "title": "Routes — Gateway Failover",
     "art": "failover_distance",
     "what": "Shows the internet lines the router actually has, and turns "
             "automatic failover on or off. With it on, the router uses "
             "whichever line is connected and has the lowest distance, and "
             "moves across by itself when one drops.",
     "steps": ['Set the order and each line\'s <b>Distance</b> on the '
               '<a href="#tab-wan">WAN tab</a> — that is where they live.',
               "Come back here and flip <b>Enable gateway failover</b> on. "
               "It goes to the router the moment you flip it &mdash; there is "
               "no second button to press.",
               "Flipping it back off removes the failover routes again.",
               "The list at the top shows what is actually live on the "
               "router, so use it to confirm your distances landed."],
     "warn": "Failover reacts when a line's own connection drops. A line that "
             "is still connected while the internet beyond it is down will "
             "not trigger it — nothing here pings a test address."},

    {"slug": "wan", "title": "WAN — uplinks and policy routing", "art": None,
     "what": "Two jobs on one tab. The top editor is where you name your "
             "internet lines, put them in priority order and give each one a "
             "<b>Distance</b>. Below that, policy routing sends specific LANs "
             "or hosts out a line you choose.",
     "steps": ["Add a row per internet line. <b>Top row is the primary</b>, "
               "second is the first backup, and so on. Drag the ☰ handle or "
               "use the arrows to reorder.",
               "Pick the <b>Interface</b> the line comes in on. A 🌐 beside a "
               "port means a live internet connection was detected on it "
               "right now — use that to find which port the ISP is actually "
               "plugged into instead of guessing.",
               "Leave <b>Type</b> on <i>Auto</i>. It works out dial-up "
               "(PPPoE) from DHCP by itself, and you only override it if it "
               "ever gets a line wrong.",
               "Leave <b>Gateway</b> blank to use the detected address. A "
               "dial-up line ignores this field entirely — RouterOS's own PPP "
               "client already routes it correctly.",
               "Set a <b>Distance</b> — <b>lower wins</b>. Leave rows blank "
               "and they number themselves 10, 11, 12… down the list, so "
               "dragging a line up or down is enough to change the order.",
               "A number you type carries the ladder with it: put 10 on the "
               "top line and the blanks below become 11 and 12; put 1 there "
               "and they become 2 and 3. Blank rows always sort below the "
               "row above them, so you can mix typed and blank rows safely.",
               "Switching failover off leaves a blank line's distance exactly "
               "as it already was — nothing is invented for a line we are not "
               "managing.",
               "Press <b>Save &amp; apply to router</b>. You get the same "
               "preview the Routes tab gives — the exact route changes your "
               "new distances produce — and you confirm them there. Your "
               "details are saved either way, even if the router cannot be "
               "reached at that moment.",
               'Failover itself is switched on over on the '
               '<a href="#tab-routes">Routes tab</a>.',
               "For policy routing, add a row marking a source subnet and the "
               "line it should go out of, then Preview and Apply."],
     "warn": "How fast a new Distance takes effect depends on the line. On a "
             "<b>DHCP or fixed line with failover on</b>, applying changes the "
             "route there and then. On a <b>dial-up (PPPoE) line</b>, RouterOS "
             "only picks the new distance up on that line's <b>next "
             "reconnect</b> — easymikrotik will not force it, because that "
             "line may be the one carrying its own connection back to us, so "
             "bouncing it risks cutting itself off. Reconnect it yourself, or "
             "wait, if you need a PPPoE change to land immediately."},

    {"slug": "security", "title": "Security — firewall", "art": None,
     "what": "Common firewall protections as switches. Rules the router "
             "already had are listed but never touched — easymikrotik only "
             "manages the ones it created itself.",
     "steps": ["Flip a switch on. The firewall rule is sent to the router "
               "straight away; flipping it off removes that same rule.",
               "A backup is taken before anything changes, and the router "
               "undoes it by itself if the change cuts it off from us.",
               "<b>Preview changes</b> only shows you what a switch would do. "
               "It changes nothing, and you never have to press it."],
     "warn": "Separately from this tab, easymikrotik watches each router's "
             "login list every poll. If an account appears that was not there "
             "before, everyone set to receive alerts for that router is "
             "emailed. If you did not create it, treat it as a compromise: "
             "someone with access has given themselves a way back in that "
             "survives a password change."},

    {"slug": "harden", "title": "Restrict management access", "art": None,
     "what": "Locks API, Winbox, SSH and WebFig down to trusted addresses, "
             "switches off insecure services and drops known attacker IPs. "
             "This is the tab that stops brute-force attempts.",
     "steps": ["Enter the addresses allowed to manage the router.",
               "Flip the switch for each service you want restricted. Each "
               "one takes effect immediately.",
               "This is the tab worth previewing first, even though you do "
               "not have to &mdash; <b>Preview changes</b> shows exactly "
               "which services you are about to shut the door on.",
               "If a switch does lock this server out, the router restores "
               "its own backup within about two minutes and comes back."],
     "warn": "Include this monitoring server's own IP in the allowed list. "
             "Leave it out and the router locks easymikrotik out along with "
             "the attackers. The safe-mode check will undo it, but you "
             "lose the router for a couple of minutes first."},

    {"slug": "nextdns", "title": "DNS", "art": None,
     "what": "Points the router at one DNS provider, and can force every "
             "client through it. NextDNS is one of the providers: it gives "
             "this router its own real NextDNS.io profile — blocklists, "
             "parental control, security protections — managed from here, "
             "with nothing to sign into on NextDNS's own site.",
     "steps": ["Switch on the provider you want: NextDNS for a full filtered "
               "profile, or one of the others. Only one is ever on, so "
               "switching another on changes to it. Moving off NextDNS asks "
               "first, because it deletes this router's NextDNS profile and "
               "its settings.",
               "<b>Allow remote requests</b> has to be on, or the router will "
               "not answer its clients at all.",
               "Optionally force client DNS. That redirects every device's "
               "port-53 traffic to the router, so nobody opts out by "
               "hard-coding 8.8.8.8 on their laptop.",
               "Every switch here applies as you flip it. The two below the "
               "providers undo themselves when you flip them back."],
     "warn": "Do not trust the banner on NextDNS's own website to tell you "
             "whether a router is connected. It reports on <b>whichever "
             "computer is viewing it</b>, so a PC with Secure DNS switched on "
             "in Chrome or Edge shows &ldquo;not using NextDNS&rdquo; even "
             "when the router is filtering perfectly. Use <b>Is this router "
             "really using NextDNS?</b> on the DNS tab instead — it asks the "
             "router itself, over the API, with no browser in the path. If "
             "the profile has no blocked domains yet it blocks "
             "<code>example.org</code> for the few seconds the test runs and "
             "removes it again. Turning NextDNS off puts back the DNS "
             "settings the router had before, rather than leaving you on "
             "whatever easymikrotik last set."},

    {"slug": "qos", "title": "Queues (QoS)", "art": None,
     "what": "Speed limits for a subnet, an interface or a whole department. "
             "Each row is a simple queue capping upload and download. Use "
             "this for a department's ceiling, and the VoIP tab to pin calls "
             "to one internet line so they keep priority.",
     "steps": ["Add a row and pick the target — a subnet like "
               "<code>192.168.1.0/24</code>, or an interface.",
               "In the Queue Setup Builder, leaving the LAN subnet blank "
               "auto-detects it from the router's bridge at run time.",
               "Set max-limit as upload/download, e.g. <code>5M/20M</code>.",
               "To pause a limit without losing it, put <code>yes</code> in "
               "the last column and Apply. Clear it again to switch the limit "
               "back on.",
               "<b>Preview</b>, then <b>Apply</b>."],
     "warn": ""},

    {"slug": "capsman", "title": "Wi-Fi / CAPsMAN", "art": None,
     "what": "The Wi-Fi tab on one router: its access points, the SSIDs and "
             "VLANs it broadcasts, the clients connected right now, and the "
             "MAC addresses blocked on that router.",
     "steps": ["Open a router's Wi-Fi tab and save its controller. Auto "
               "detect works for both RouterOS 7 wifi and legacy caps-man. "
               "Pending APs are listed; press Adopt to approve one.",
               "Save an SSID profile for each network on this router. Give "
               "staff and IoT their own VLAN and passphrase; leave guest "
               "networks isolated.",
               "Use Block on a live client to add it to this router's denied "
               "ACL immediately, or Disconnect to make it authenticate "
               "again. Unblock removes the rule from the same list.",
               "Press <b>Sync to router</b> when the profiles are right. It "
               "publishes them and the blocked-MAC list to this router only, "
               "and records the result on its controller row."],
     "warn": "Sync to router writes to the router whose tab you are on, not "
             "to the rest of the fleet. Open another router's tab to change "
             "its Wi-Fi. A router that is offline is reported on the page; "
             "read the sync result before pressing it again."},

    {"slug": "guest-wifi", "title": "Guest Wi-Fi", "art": None,
     "what": "The Guest Wi-Fi tab on one router: a branded splash page for "
             "its visitors. It asks for the details you choose, saves them "
             "as leads, then hands the guest to that router's hotspot login. "
             "The portal URL is public — share it with anyone who needs "
             "guest access.",
     "steps": ["Open the router's Guest Wi-Fi tab. In Portal Studio, set the "
               "brand name, headline, colours and terms, then set the "
               "hotspot interface, guest speed and session length.",
               "Decide which fields are required. Marketing opt-in is off "
               "unless you tick it; accepted terms are always recorded.",
               "Copy the portal URL from the preview, and put the "
               "login.html override shown there into Files → hotspot on "
               "that router so guests are sent to your page first.",
               "Press <b>Push to hotspot</b> to provision this router's user "
               "profile, hotspot, guest account and walled garden. Leads "
               "from this router are searched and exported as CSV on the "
               "same tab."],
     "warn": "The guest password is public by design — it is printed on the "
             "splash page handoff. Do not reuse it for staff Wi-Fi. Leads "
             "are personal data: keep the opt-in and your terms accurate."},

    {"slug": "voip", "title": "Queues — VoIP priority", "art": None,
     "what": "Phone calls go first on the upload, so they do not break up "
             "while somebody else is sending a large file. The router shapes "
             "its own upload to just under the line's speed, so the queue "
             "forms on the router, where calls can jump it, instead of in the "
             "ISP's modem, where they cannot.",
     "steps": ["Run a speed test while the office is quiet and note the "
               "upload speed.",
               "Choose the internet line. For a PPPoE line pick the "
               "<code>pppoe-out</code> connection, not the port under it.",
               "Set <b>Shape the upload to</b> about 90% of that speed, e.g. "
               "18 on a 20 Mbps upload. Set it at or above the real speed "
               "and nothing changes, because the queue still forms in the "
               "modem.",
               "Pick the phone system, or ask your provider which voice "
               "(RTP) ports it uses and choose Other.",
               "<b>Preview switching it on</b>, then confirm with Safe mode "
               "ticked.",
               "Switching it off removes everything it added, and turns "
               "FastTrack and the SIP helper back on exactly as they were."],
     "warn": "It turns FastTrack off, so the router's processor handles every "
             "packet: a small router on a fast line can slow down, so check "
             "System → Resources at a busy time. Only the line you choose is "
             "shaped; while the router is on a backup line, calls get no "
             "priority. Calls already in progress keep their old path until "
             "they end, and calls carried inside a VPN are not recognised."},

    {"slug": "portfwd", "title": "Port forwarding", "art": None,
     "what": "Opens an external port through to a device inside the LAN — a "
             "camera recorder, a PBX, a server. Forwards the router already "
             "has can be adopted so they show up here too.",
     "steps": ["Add a row: external port, internal IP, internal port.",
               "<b>Preview</b>, then <b>Apply</b>."],
     "warn": "A port forward is a hole in the firewall by definition. Only "
             "forward what genuinely has to be reachable, and never expose a "
             "device's admin page this way."},

    {"slug": "nat", "title": "NAT", "art": None,
     "what": "Shows every NAT rule on the router, top to bottom, and lets you "
             "change the order they run in. The first rule that matches wins, "
             "so order matters. Rules RouterOS makes by itself (dynamic) are "
             "shown but cannot be moved.",
     "steps": ["Use <b>Up</b> and <b>Down</b> to move a rule.",
               "<b>Preview</b> shows each move, then <b>Apply</b>. With Safe mode "
               "ticked, a backup is taken first and the old order comes back "
               "by itself if the router stops answering."],
     "warn": "Moving a masquerade or dst-nat rule can cut a whole site off the "
             "internet or break a port forward. Change one rule at a time."},

    {"slug": "tunnel", "title": "VPN — connecting sites together",
     "art": "tunnel_sites",
     "what": "Lets two of your sites reach each other's LANs across the "
             "tunnels their routers already hold open to the hub. You are not "
             "building a new VPN here, just choosing which networks are "
             "allowed through the one that exists. Further down, <b>Remote "
             "users</b> lets a laptop or phone connect straight to this site "
             "over WireGuard (see the Guide's VPN section).",
     "steps": ["Both routers have to be provisioned and online already.",
               "Tick the other sites this router should be able to reach.",
               "<b>Preview</b>, then <b>Apply</b>.",
               "Do the same on the other router — both ends must allow it "
               "before any traffic flows."],
     "warn": "The two sites need different LAN ranges. If both are on "
             "192.168.1.0/24, neither can tell its own network from the "
             "other's and nothing will route."},

    {"slug": "interfaces", "title": "Interfaces", "art": None,
     "what": "A read-only list of the router's physical ports, VLANs and "
             "bridges, showing what is up and what is passing traffic. Handy "
             "for finding the exact interface name to type into another tab.",
     "steps": ["Look up the interface name you need.",
               "Nothing on this tab changes the router."],
     "warn": ""},

    {"slug": "remote", "title": "Remote access", "art": None,
     "what": "Creates a temporary RouterOS login for Winbox, SSH or WebFig "
             "that expires on its own. No firewall opening, and no VPN client "
             "to set up on the technician's laptop.",
     "steps": ["Type who the login is for and click <b>Create</b>.",
               "Hand over the username and address it shows you — the "
               "password appears once, right after creating it.",
               "It stops working on its own after the timeout shown on the "
               "tab; you do not have to remember to remove it.",
               "It expires by itself. To cut access sooner, delete the row "
               "and Apply."],
     "warn": ""},

    {"slug": "scripts", "title": "Custom scripts", "art": None,
     "what": "For anything the other tabs do not cover: paste RouterOS "
             "commands and run them. <b>Save</b> stores the script on the "
             "router tagged as ours, <b>Run</b> executes it, <b>Remove</b> "
             "deletes it, and a <b>timer</b> runs it by itself every day or "
             "every week at a set time — a nightly reboot, say. "
             "Everything is previewed first and logged.",
     "steps": ["Paste the script.",
               "<b>Preview</b> to see exactly what will be sent.",
               "<b>Save</b> stores it on the router — <b>it does not run it</b>.",
               "Use <b>Run</b> on a saved script to actually execute it.",
               "To run it on a timer, tick <b>Recurring</b> (on the add "
               "form, or beside a saved script), pick <b>Every day</b> or "
               "<b>Every week</b> and the time &mdash; the day is only asked "
               "for weekly &mdash; and <b>Save timer</b>. Untick Recurring to "
               "take the timer off. The router keeps the timer itself, by "
               "its own clock, so it runs even when this site cannot reach "
               "it."],
     "warn": "Removing a saved script does <b>not</b> undo whatever it "
             "already did to the router — write an undo script for that, or "
             "use the typed tabs, whose changes are reversible. Nothing here "
             "is checked for correctness either: it is your script, sent as "
             "typed. The safe-mode self-check still applies, so a script that "
             "cuts the router off does get rolled back."},

    {"slug": "update", "title": "Update RouterOS", "art": None,
     "what": "Checks for RouterOS upgrades and installs them. The check also "
             "runs on its own every night at midnight, which is what fills in "
             "the “update available” column on the Devices list.",
     "steps": ["Click to check for updates, or just read last night's result.",
               "When an update is available, click <b>Update now</b> and pick "
               "<b>Download and install now</b>, or <b>Download now, restart "
               "later</b> with the time the router should restart.",
               "The restart goes by the router's own clock and time zone, "
               "shown beside the time. A planned restart can be cancelled "
               "until then.",
               "The router installs the update as it restarts, and is back "
               "in two or three minutes. Meanwhile it shows as "
               "<b>Restarting</b>, and no offline email goes out unless it "
               "is still down five minutes after it went offline. The same "
               "goes for Reboot, a restored backup, and a script that "
               "restarts the router."],
     "warn": "Installing an upgrade restarts the router. Everything at that "
             "site is offline for 2–3 minutes, so do it out of hours, or "
             "download now and restart later."},

    {"slug": "departments", "title": "Departments", "art": None,
     "what": "One company, several networks. Each department gets its own "
             "VLAN, its own IP range and its own NextDNS profile — so "
             "Sales can reach Instagram because that is where the customers "
             "are, and Support cannot, but keeps YouTube for the guides. "
             "Departments cannot reach each other; all of them reach the "
             "internet. Give each one a speed limit on the Queues tab, and "
             "pin VoIP calls to the internet line you want them to use.",
     "steps": ["Add a department: a name, a VLAN number, an IP range like "
               "<code>10.20.20.0/24</code>, and the ports its desks are "
               "plugged into.",
               "Make that department a profile in NextDNS and set its "
               "blocking there — that is where Instagram gets allowed "
               "for one and not the other.",
               "Open that profile's NextDNS setup page and copy the "
               "resolver addresses it lists into <b>Clients use these DNS "
               "servers</b>. <b>This is the step that makes the filtering "
               "actually different</b>, and skipping it leaves the "
               "department sharing everyone else's.",
               "Read the plan shown above the form before pushing. It is "
               "the whole change, in order.",
               "Afterwards, switch on <code>vlan-filtering</code> on the "
               "bridge by hand, once the ports read correctly."],
     "why": "RouterOS can only hold ONE DNS-over-HTTPS profile, so pointing "
            "every department at the router gives them all identical "
            "filtering — which defeats the point. Instead each VLAN's "
            "DHCP hands its own clients their own profile's addresses, and "
            "they talk to NextDNS directly. A department with no addresses "
            "of its own still gets its network and its isolation; it just "
            "gets the same filtering as everyone else, and the tab says so "
            "rather than letting somebody discover it.\n\n"
            "Nothing is pushed when you save. VLANs and port moves take a "
            "site off the air when they are wrong, so the change is written "
            "down, shown back as a plan, and applied deliberately. "
            "vlan-filtering is deliberately left for you: turning it on in "
            "the same unattended push that creates the VLANs is how "
            "somebody loses the link they are managing the router over."},

    {"slug": "wgextra", "title": "Extra WireGuard", "art": None,
     "what": "Connects this router to another WireGuard VPN server, such as "
             "AdGuard VPN, alongside the tunnel we manage it over. Only the "
             "addresses listed in Allowed IPs go through it: a route is added "
             "for each one, devices on the LAN are masqueraded behind the "
             "tunnel address, and new connections coming in from the tunnel "
             "are dropped. Everything else, including our management "
             "connection, carries on as before.",
     "steps": ["Open the WireGuard config file the VPN provider gave you.",
               "Give the connection a short name, like <code>adguard</code>. "
               "It becomes the interface name on the router.",
               "From <b>[Interface]</b>, copy <b>PrivateKey</b> and "
               "<b>Address</b>. The DNS line is not used: the router has one "
               "DNS setting, and the DNS tab owns it.",
               "From <b>[Peer]</b>, copy <b>PublicKey</b>, "
               "<b>AllowedIPs</b>, <b>Endpoint</b> and "
               "<b>PersistentKeepalive</b>.",
               "Preview, read the plan, then apply with Safe mode left on.",
               "Reload the tab after a minute. The connection should show "
               "a last handshake; if it says there is none yet, a key or "
               "the endpoint is wrong."],
     "warn": "Anything that would cut the site off is refused before it is "
             "sent: 0.0.0.0/0, or a range covering our management server, the "
             "router's internet gateway, its own networks or the VPN server "
             "itself. The private key goes to the router and is not stored or "
             "shown here; leave its box blank to keep the current key."},

    {"slug": "backups", "title": "Backups", "art": None,
     "what": "Configuration backups of the router, kept on its own flash. One "
             "is taken automatically before every change you apply, so there "
             "is always a way back that you did not have to remember to make.",
     "steps": ["Take a backup by hand at any time with the button. Give it "
               "a label if you like: it is saved as "
               "<code>mikromon-&lt;label&gt;-&lt;time&gt;</code> and kept "
               "until you delete it.",
               "Automatic ones are named "
               "<code>before-&lt;feature&gt;-&lt;time&gt;</code>, so you can "
               "find the snapshot from just before a change went wrong.",
               "The dashboard keeps its newest 10 automatic backups (2 on "
               "routers with 16 MB of flash) and deletes older ones before "
               "saving a new one. The tab shows how much flash is free.",
               "<b>Check for space to free</b> lists everything using the "
               "router's storage. The dashboard's own old backups come "
               "ticked, to delete in one go; everything else (upgrade "
               "packages, containers, a web proxy cache, logs, backups made "
               "in Winbox) is listed with what it is and how big it is, "
               "folders added up, for you to remove in Winbox → Files. When "
               "the files do not add up to the space used, it says how much "
               "is used outside them, and checks the usual reasons.",
               "To keep a copy off the router, click <b>Download</b> beside "
               "it, or <b>Download it</b> straight after making one. The "
               "file is copied off the router over SSH, so SSH has to be on "
               "(it can be limited to the management tunnel). A backup "
               "holds the router's whole configuration, passwords and keys "
               "included: keep it somewhere safe."],
     "warn": "The dashboard only ever deletes files it made itself, named "
             "before-… or mikromon-… with a date and time. Anything put on "
             "the router another way is never deleted from here. Restoring "
             "reboots the router, so the site drops for a minute or two."},

    {"slug": "tempaccess", "title": "Temp Access", "art": None,
     "what": "A time-limited window for someone else to reach the router "
             "directly — an ISP technician, a vendor — that closes on its own "
             "when the time is up.",
     "steps": ["Set how long it should stay open.",
               "Apply, and share the details it gives you.",
               "It closes automatically. Nothing to remember to clean up."],
     "warn": ""},
    {"slug": "share", "title": "Share", "art": None,
     "what": "Give one person at another company access to THIS router and "
             "nothing else of yours — an IT partner, a landlord's "
             "contractor, the branch's own manager.",
     "steps": ["Enter the email they sign in with. They need an account "
               "already; this does not create one.",
               "Leave 'let them manage' unticked unless they really "
               "need to push config. They can always watch it either way.",
               "Share. They see this one router on their own dashboard, "
               "and none of your others, your team or your billing.",
               "Stop sharing whenever you like — only you can, and it "
               "takes effect immediately.",
               "<b>Handing the router over for good?</b> Use <b>Transfer to "
               "another company</b> below the sharing list. Enter the email "
               "of an owner of that company: they accept it on their "
               "Devices page, because it then counts towards their packet. "
               "It moves with its history and settings; anyone you shared "
               "it with, and any team member it was allocated to, loses "
               "access. Until they accept, it stays yours, and you can "
               "cancel the offer."],
     "warn": "Sharing with management lets somebody outside your company "
             "change a live router. Start with view-only; it is easy to "
             "grant more later and awkward to explain afterwards."},
]

BY_SLUG = {t["slug"]: t for t in TABS}

# The warnings that stayed on the tab itself as well as in the guide. A
# warning is only useful at the moment of action -- moving "include this
# server's IP or you lock yourself out" into a help page nobody has open is
# how someone loses a router.
ONPAGE_WARNINGS = {
    "harden": "Include this monitoring server's own IP below, or the router "
              "will lock easymikrotik out along with the attackers.",
    "update": "Installing restarts the router — the site goes offline for "
              "2–3 minutes.",
    "portfwd": "Every forward is a hole in the firewall. Never expose a "
               "device's admin page.",
    "scripts": "Scripts are sent exactly as typed and are not checked.",
}
