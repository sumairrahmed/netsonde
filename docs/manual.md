# Netsonde manual

How each screen works, what is sent over the network, and what the limits are. For an overview, see the [README](../README.md).

## Choosing what to scan

Click the name at the top left. The list holds this PC, the networks Windows is connected to and everything scanned before. You can also type an address, a range (`10.0.0.5-20`) or a network (`10.0.0.0/24`), up to 65,536 addresses. Opening one sends nothing; the scan starts with the scan button.

**Networks are kept apart, even if they use the same addresses.** A Wi-Fi at home and one at work often both use 192.168.0.0/24. Netsonde tells them apart by their router and by the number Windows gives each network, and keeps scans, changes, reports, script answers and left-out addresses for each. The list shows the name of the Wi-Fi, its addresses, and the adapter with its hardware name. Networks you are not connected to can be looked at, but not scanned. If the PC changes to another network during a scan, the scan is stopped and nothing is saved.

- Cable and Wi-Fi of the same router are one network. So are a main and a guest Wi-Fi that share the same addresses and router.
- A new router with the same Wi-Fi name stays the same network as long as Windows sees it as the same.
- Typed addresses belong to the network this PC is on. Over a VPN that is usually the network you are really on, not the one at the other end.
- Scans from older versions are sorted by the router they found. Those without a router stay in an entry of their own unless their devices show where they were made.
- While the window is open, Netsonde asks Windows every few seconds which networks it is on. If Windows does not know the router's hardware address, the router is asked for it.

**Scan only networks you are allowed to scan.** Netsonde asks for confirmation before it opens public addresses for the first time.

## Installing

Start the setup file. **Only for me** needs no administrator rights and lets you choose the folder. **For everyone on this PC** puts Netsonde in Program Files, and Windows asks for permission. Netsonde then is in the Start menu, and on the desktop if you want. Nothing is downloaded. If Nmap is missing, the last page leads to nmap.org.

**Updates.** Netsonde looks for a newer version of itself when it starts and once a day while it is open. If there is one, **Update available** appears above Settings. **Update now** downloads the setup file, checks that it is the one the release names, closes Netsonde, updates it and opens it again. Nothing is downloaded or installed before you press that. A portable copy leads to the download page instead: put the new files over the old ones and keep the folder `data`. GitHub is asked for the list of releases and sees your internet address; nothing about you or your networks is sent. You can turn it off under Settings, Updates.

A newer setup file also updates the Netsonde that is there; quit Netsonde first, also in the tray. The scan history stays.

To uninstall, use Settings, Apps in Windows. The scan history stays there too, unless you tick that it should be deleted. Netsonde only deletes files it installed itself.

As long as the files are not signed, Windows may warn that it does not know the publisher.

## Portable version

The portable zip holds a folder that can be put anywhere, also on a USB stick. Start `netsonde.exe` in it. Everything Netsonde keeps goes into the folder `data` beside it, as long as `portable.txt` is there; apart from reports you save, and files in Windows' temporary folder that are deleted after each scan. Unpack the whole zip first: started from inside it, the program does not see `portable.txt` and uses the normal folder in your Windows profile. Do not put the folder into Program Files, where it may not write.

It starts with an empty history. To take an existing one along, quit Netsonde and copy `netsonde.db` from `%LOCALAPPDATA%\Netsonde` into `data`. The history is not encrypted, so look after the stick.

## New scan

**New scan** sets up a scan in detail: several addresses, ranges and networks at once, addresses to leave out, a scan type, ports, scripts and speed. The command it comes down to is shown beside it, and the parts a setting stands for light up while the pointer is on it. Settings can be saved as a scan type of your own, which then also appears in the menu beside Scan.

Addresses left out are remembered for that target. Every later scan of it leaves them out too, however it is started, and neither Nmap nor Netsonde's own search contacts them. A device that is left out is not reported as gone. The list belongs to one target: scanning the same address under another target is not affected.

| Setting | What Nmap gets |
|---|---|
| Find devices | `-sn`; no ports are checked |
| 100 common, 1,000 common, All, Choose | `-F`, nothing, `-p-`, `-p` with your list |
| Standard checks | `-sC` |
| Known weaknesses | `--script "vuln and not (external or dos)"`: without the scripts that send results to outside services or try to crash a device |
| Gentle, Normal, Fast | `-T2`, `-T3`, `-T4` |

What scripts report is shown with the port in a device's details. Recognising the operating system and half-open scans need administrator rights and Npcap; see below. When a scan covers more than one connected network, or adds addresses elsewhere, Nmap looks for the devices everywhere, which finds fewer of them than Netsonde's own search below.

## Scans with administrator rights

**Operating system** (`-O`) and **Half-open** (`-sS`) let Nmap send packets of its own. Windows allows that only with administrator rights, and Nmap needs the Npcap driver for it, which its installer includes. Without Npcap, both stay greyed out.

When such a scan starts, Windows asks for permission, once for each scan. If you say no, nothing is scanned. Only Nmap gets the rights: the window stays a normal program, and a second, invisible copy of Netsonde starts Nmap and ends with the scan. That copy

- takes what to scan, never a command, and checks every value again;
- runs only an Nmap in Program Files, because any program could change one elsewhere;
- keeps Nmap from using scripts and data files from your profile, for the same reason.

Windows shows the publisher as unknown, because Netsonde is not signed yet. A half-open scan leaves finding ports to Nmap, since Netsonde's own fast way completes connections.

## How devices are found

On a network this PC is connected to (up to 4,096 addresses), Netsonde first asks Windows for the hardware address of every address. Every device has to answer that, even when its firewall ignores everything else. Nmap then checks the ports of the devices found. On other networks Nmap looks for devices itself by trying common ports, which misses devices that ignore them.

The questions are spread over a few seconds, because Wi-Fi drops many of them when they come all at once. Netsonde asks at least three times, and goes on as long as new devices turn up, so phones that save power have several chances. Devices that turn up late have their ports checked too, except in scans that leave finding ports to Nmap; there they are listed with "Not checked". A phone in deep sleep, or a device that is off, can still be missing.

Changes are worked out from the last 24 scans of a network, not only the previous one. A device is new if none of the earlier ones had it, and "Seen again" if an earlier one had it but the previous one did not. It counts as gone once it misses 3 scans in a row. Each port is compared with the latest earlier scan that checked it.

The Changes screen has three views. **To review** lists every change that nobody has marked as expected yet, however many scans have run since. **All** lists every change of the latest 200 scans. **History** shows each changed port and device in every scan, and compares any two scans. A port that a scan did not look at is shown as not checked, not as closed. Only the latest 200 scans are read, so an unmarked change older than that is no longer listed. Deleting a scan also removes the changes it found.

**Scans** lists every scan kept for the network, with what each one changed. From there you can open the results as they were, scan again the same way, copy the command, save Nmap's XML, or delete a scan. The XML has the full command in it, including the path of a temporary folder with your Windows user name. Hardware addresses are known only for devices on the same network as this PC. IPv6 and host names are not supported yet.

## How open ports are found

Windows tries a closed port three times before it says so, which takes 2 seconds, and Nmap's connect scan waits for that. Netsonde therefore finds the open ports itself: it tries each port once and silent ones a second time, up to 1,200 at the same time and 120 on one device. A device that answers nothing at all gets up to 480. Nmap then looks only at the ports that are open. A quick sweep of a home network with 8 devices went from 38 to 10 seconds; a second look for sleeping devices, added since, takes a few more. All 65,535 ports of one PC went from an estimated 45 minutes to a minute and a half.

- What Nmap finds stays the same; the ports tried are the ones Nmap itself would try, read from its own list.
- The command on screen is the one Nmap got, with only the open ports in it. The output says how many ports Netsonde tried. **Save as XML** saves Nmap's part, so closed ports are not in that file.
- Gentle scans leave everything to Nmap, for devices that cannot take much at once. So do scans of more than 1,024 addresses on networks this PC is not on.
- **Settings, Scanning, Find open ports the fast way** turns it off.

Finding out what runs behind a port still takes Nmap up to 20 seconds or more, because some services answer late.

## While a scan runs

Devices appear in the list and on the map as they are found, then their open ports, and at the end what runs behind them. "Checking" means that the ports of a device are still being tried. Nothing is called new, closed or gone before the end, because what is missing may only not have been found yet. If the network was scanned before, **Show last results** goes back to those while the scan goes on. Reports, scripts and Changes always use the last scan that is complete.

You can open another network meanwhile, and scan it too. Up to three networks are scanned side by side. More scans, and a second one of the same network, wait and start by themselves. **Scans** lists what runs and waits. Results are saved with the network they belong to.

**Stop** ends a scan and keeps what it had found by then. Such a scan is listed as "Stopped". It is not compared with others, because half a scan would make devices look gone.

Closing the window does not stop a scan: Netsonde stays in the tray, beside the clock. If you quit during a scan, it asks whether to go on, to close when the scan is finished, or to stop it.

## In the tray

When you close the window, Netsonde keeps running as an icon beside the clock. Windows may put it behind the small arrow there; drag it out to keep it in sight. A click opens the window, and a right-click offers **Settings** and **Quit Netsonde**. While a scan runs, the icon says how far it is when you point at it.

Notifications tell you that Netsonde stays in the tray, how a scan ended while you were doing something else, what a planned scan found, and that there is a new version. **Settings, Closing and notifications** turns each of them off, makes the icon monotone, or lets Netsonde quit when its window is closed.

Only one Netsonde runs at a time. Starting it again brings the open window to the front, also if you start another copy, such as a portable one.

## Scans from Nmap and Zenmap

**Scans, Import** adds scans that were saved as XML, one file or many at once. If Zenmap keeps a history on this PC, it can be taken over as a whole. The files stay as they are.

- Imported scans are sorted by the time they were made, so an old one never counts as the latest. They are compared like your own, and changes between them show up as changes to review.
- Addresses do not tell where a scan was made. If they fit the network on show, Netsonde asks whether it was that one. Otherwise the scans get an entry of their own.
- What was scanned is taken from the command in the file, or from the devices if it holds names.
- Scans that were stopped, and those without any address, are left out. The same scan is never added twice.
- If you chose in Settings to keep only some scans, that counts for imported ones too: old ones are deleted after the next scan of that network.

## UDP

Under **New scan**, **UDP services too** asks 36 ports over UDP, among them DNS, DHCP, TFTP, NTP, NetBIOS, SNMP, VPN, SIP and mDNS. It needs Npcap, and Windows asks for administrator rights.

UDP is slow and less certain than TCP: a device that has nothing to say does not answer at all. Netsonde lists a UDP port only if it answered. If it falls silent later, that is not reported as closed, only if the device says so. UDP ports are written with their protocol, such as 161/udp, and `port:161/udp` finds them. Scripts and ready checks use TCP only.

## Planned scans

Under **New scan**, **When** makes a scan start by itself: every hour, every 6 hours, every day, on workdays or once a week. **Plan this scan** adds it to the list under **Scans**, where you can pause or delete it and see how it went last time.

- Windows starts it through its Task Scheduler. Netsonde does not have to be open, and nothing of it runs in between. The PC has to be on, and you have to be signed in.
- If the PC was off or asleep at that time, Windows starts the scan as soon as it can.
- You get a notification if a device or port is new or gone, or if the scan failed. A click on it opens that network. If nothing changed, you hear nothing.
- If the PC is on another network at that time, nothing is scanned.
- Scans that need administrator rights cannot be planned, because Windows would ask for permission each time.
- Uninstalling Netsonde deletes the plans of the person who uninstalls it. A portable copy can plan scans too, which leaves a task and a few settings in Windows; delete the plans before you remove the copy.

## Cabling

A scan sees every device one step from the router and cannot tell how it is plugged in. Managed switches can. On the map, **Cables** asks them over SNMP and then shows a branch for each switch, with its devices in the order of the ports.

1. Turn on SNMP version 2c on the switch, with a password (community) that may only read. This PC has to be allowed to ask.
2. Scan the network, so that the devices and their hardware addresses are known.
3. Open **Map, Cables**, type the addresses of the switches and the password, and press **Read**.

- "Shared" means that several devices are behind that port: something is in between that was not asked, such as an access point or a small switch.
- "On no switch" are devices that no switch knew at that moment. Switches forget a device after some minutes of silence, so read them soon after a scan.
- Devices on other networks have no known hardware address and cannot be placed.
- What was read is kept until you read again, and the map says from when it is.
- Netsonde only reads and never changes a switch. It does not guess passwords. The password is encrypted on this PC for your Windows account, but SNMP version 2c sends it over the network in plain text. Version 3 is not supported yet.
- Some switches, among them older ones from Cisco, keep a separate list for each virtual network behind passwords of the form `password@10`. Those show only the first network.

## What a device is

Every scan also tries to find out what each device is. The details panel shows the vendor, maker, model, system and what the device offers, and "Told by" says where that came from. Results that are only likely say "probably".

**Hostname** is what a device is called on the network. The tables under Devices show it first, with the model or a friendlier name such as "Living room TV" below it. A device without a hostname is shown by its name or model, and a name you gave always comes first. Search finds both, and reports have a column for it. Many phones only say "Android", and some devices give no name at all.

| Source | What it can tell |
|---|---|
| Hardware address | Who made the network hardware. Looked up in `nmap-mac-prefixes`, a file of the Nmap on this PC, so nothing is sent. An old Nmap does not know newer hardware |
| mDNS, AirPlay and Cast | Name, model and services of phones, printers, TVs, speakers and Apple devices |
| UPnP | Name, maker and model of routers, TVs and media devices |
| NetBIOS and LLMNR | Name and workgroup of Windows computers and network storage |
| DNS | The name your DNS server or router knows. Many home routers know none |
| Ping | Whether the system is more likely Windows or something else |
| Web page | The title of the page on an open web port |
| Windows | Name, maker, model and version of this PC |

Devices on the scanned list are asked directly. If the scan covers a whole network with nothing left out, Netsonde also asks aloud (multicast), which more devices answer. Addresses left out are never asked. There is no signing in, and no password is tried. **Settings, Scanning, Ask devices what they are** turns the asking off; the vendor lookup stays.

**Names and notes.** *Add a name or note* in a device's details gives it a name of your own, which then replaces the found one everywhere: lists, map, changes, older scans and reports. Search finds both names and the text of notes. An empty name brings back the found one. Going to another device or screen saves what you typed; Esc drops it.

They belong to the hardware address, so they follow the device when its address changes, and to other networks. If the hardware address is not known, as on networks behind a router, they belong to the address on that network. Devices behind a Wi-Fi repeater, which share its hardware address, are told apart by their address. Deleting the history of a network keeps them. Reports always contain the names; notes only go in if you turn that on under **Settings, Reports**. Notes are kept unencrypted, so do not write passwords in them.

**Private addresses.** Phones, tablets and laptops often make up a hardware address so that they cannot be followed. Such a device is marked "private", because no vendor can be looked up for it. When it changes its address, it shows up as a new device, without the name you gave it. Many devices, phones above all, answer few questions or none, and stay "Unknown device". What a device says about itself is not checked and can be wrong.

## Map

The map is an open canvas with the router on top and a branch for each group: by **Type**, **Vendor** or **System**. Turn the mouse wheel to zoom at the pointer, drag the ground to move around, and drag a device to put it somewhere else. Its place is kept for that network and that way of grouping. The buttons on the left zoom, show everything again, and put devices back in order.

A device with something to review is orange. Selecting one draws its whole line back to the router. A dashed line means that a device is on the network but did not answer Nmap. Click the name of a group to see its devices in the list. Networks with more than 40 devices show up to 8 of each group, those with changes first, and the rest under "more".

The branches are groups, not cables. For a scan, every device is one step from the router, so it cannot tell which switch a device is plugged into.

## Scripts

**Ready checks** ask nine questions of the devices the latest scan found, and give the answers in plain words: certificates, encryption strength, file sharing, EternalBlue, Remote Desktop, SSH, web pages, factory passwords and MySQL. A device that does not answer is shown as such, never as fine. **All scripts** lists every script of the installed Nmap, read from its own files, with what it does, how many devices here it fits, and what it may do to them.

Nothing runs until the button is pressed, and only on devices that have a port the script looks at. Scripts that can crash a device, use a hole, guess passwords or tell an outside service have to be agreed to each time one is chosen. Addresses left out of scans are left out here too. **Run a script** in a device's details opens the same screen for that device.

Answers are kept with the network, apart from its scans, so they never count as changes. Settings that hold a password are hidden in the command and not saved. What a script reports is saved as Nmap wrote it, which can include a password that it found. Scripts that need UDP cannot run yet, and those that ask the whole network may need a working Npcap.

## Reports

**Reports** has five ready-made reports of the scan on show: changes since an earlier scan, the device list, open ports, remote access (SSH, Telnet, Remote Desktop and VNC), and everything together. Each can be saved as a web page, a spreadsheet (CSV), Markdown or JSON. For a PDF, open the web page and print it from the browser. **Export** on Devices and the map opens the same screen, for the ticked devices only if any are ticked.

A web page loads nothing from the internet, and what devices say about themselves is written as plain text in every file type. In a spreadsheet, text that starts like a formula gets an apostrophe in front, so that it does not run. Reports contain addresses and hardware addresses, so think about who gets them. Saved files are listed on the screen for as long as they stay where they were saved; removing one from the list does not delete the file.

## Settings

Choices count at once; there is nothing to save. They are kept with the scan history.

| Topic | What can be set |
|---|---|
| Nmap | The folder of the Nmap to use. Also shows its version and what works on this PC |
| Scanning | What the scan button runs, its speed, addresses that are never scanned on any network, whether devices are asked what they are, and whether open ports are found the fast way |
| Changes | After how many missed scans a device counts as gone, ports whose changes are not reported, and whether devices that come back are pointed out |
| Networks and history | Names for networks, how long scans are kept, and deleting the history of a network |
| Reports | Folder, file type for lists, and whether hardware addresses and your notes about devices are included |
| Display | Text size (the whole window grows along, as far as it has room) and a 12 or 24-hour clock |
| Closing and notifications | Whether Netsonde stays in the tray when its window is closed, a colored or monotone icon there, and which notifications you get |
| Updates | This version, whether there is a newer one, and whether Netsonde looks for it |
| About and privacy | Licences, and what leaves this PC |

If fewer scans are kept, older ones are deleted for good after the next scan of their network. A scan with changes that nobody reviewed stays, with those after it, and so do the 23 scans before the oldest one kept, which are needed to compare it with.
