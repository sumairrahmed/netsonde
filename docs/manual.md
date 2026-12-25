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

## Portable version

The portable zip holds a folder that can be put anywhere, also on a USB stick. Start `netsonde.exe` in it. Everything Netsonde keeps goes into the folder `data` beside it, as long as `portable.txt` is there; apart from reports you save, and files in Windows' temporary folder that are deleted after each scan. Unpack the whole zip first: started from inside it, the program does not see `portable.txt` and uses the normal folder in your Windows profile. Do not put the folder into Program Files, where it may not write.

It starts with an empty history. To take an existing one along, close Netsonde and copy `netsonde.db` from `%LOCALAPPDATA%\Netsonde` into `data`. The history is not encrypted, so look after the stick.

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

What scripts report is shown with the port in a device's details. Operating system detection and half-open scans need administrator rights and are not available yet. When a scan covers more than one connected network, or adds addresses elsewhere, Nmap looks for the devices everywhere, which finds fewer of them than Netsonde's own search below.

## How devices are found

On a network this PC is connected to (up to 4,096 addresses), Netsonde first asks Windows for the hardware address of every address. Every device has to answer that, even when its firewall ignores everything else. Nmap then checks the ports of the devices found. On other networks Nmap looks for devices itself by trying common ports, which misses devices that ignore them. A device noticed only later in a scan is listed with "Not checked".

Changes are worked out from the last 24 scans of a network, not only the previous one. A device is new if none of the earlier ones had it, and "Seen again" if an earlier one had it but the previous one did not. It counts as gone once it misses 3 scans in a row. Each port is compared with the latest earlier scan that checked it.

The Changes screen has three views. **To review** lists every change that nobody has marked as expected yet, however many scans have run since. **All** lists every change of the latest 200 scans. **History** shows each changed port and device in every scan, and compares any two scans. A port that a scan did not look at is shown as not checked, not as closed. Only the latest 200 scans are read, so an unmarked change older than that is no longer listed. Deleting a scan also removes the changes it found.

**Scans** lists every scan kept for the network, with what each one changed. From there you can open the results as they were, scan again the same way, copy the command, save Nmap's XML, or delete a scan. The XML has the full command in it, including the path of a temporary folder with your Windows user name. Hardware addresses are known only for devices on the same network as this PC. IPv6 and host names are not supported yet.

## What a device is

Every scan also tries to find out what each device is. The details panel shows the vendor, maker, model, system and what the device offers, and "Told by" says where that came from. Results that are only likely say "probably".

| Source | What it can tell |
|---|---|
| Hardware address | Who made the network hardware. Looked up in `nmap-mac-prefixes`, a file of the Nmap on this PC, so nothing is sent. An old Nmap does not know newer hardware |
| mDNS, AirPlay and Cast | Name, model and services of phones, printers, TVs, speakers and Apple devices |
| UPnP | Name, maker and model of routers, TVs and media devices |
| NetBIOS | Name and workgroup of Windows computers and network storage |
| Ping | Whether the system is more likely Windows or something else |
| Web page | The title of the page on an open web port |
| Windows | Name, maker, model and version of this PC |

Devices on the scanned list are asked directly. If the scan covers a whole network with nothing left out, Netsonde also asks aloud (multicast), which more devices answer. Addresses left out are never asked. There is no signing in, and no password is tried. **Settings, Scanning, Ask devices what they are** turns the asking off; the vendor lookup stays.

**Names and notes.** *Add a name or note* in a device's details gives it a name of your own, which then replaces the found one everywhere: lists, map, changes, older scans and reports. Search finds both names and the text of notes. An empty name brings back the found one. Going to another device or screen saves what you typed; Esc drops it.

They belong to the hardware address, so they follow the device when its address changes, and to other networks. If the hardware address is not known, as on networks behind a router, they belong to the address on that network. Devices behind a Wi-Fi repeater, which share its hardware address, are told apart by their address. Deleting the history of a network keeps them. Reports always contain the names; notes only go in if you turn that on under **Settings, Reports**. Notes are kept unencrypted, so do not write passwords in them.

**Private addresses.** Phones, tablets and laptops often make up a hardware address so that they cannot be followed. Such a device is marked "private", because no vendor can be looked up for it. When it changes its address, it shows up as a new device, without the name you gave it. Many devices, phones above all, answer few questions or none, and stay "Unknown device". What a device says about itself is not checked and can be wrong.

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
| Scanning | What the scan button runs, its speed, addresses that are never scanned on any network, and whether devices are asked what they are |
| Changes | After how many missed scans a device counts as gone, ports whose changes are not reported, and whether devices that come back are pointed out |
| Networks and history | Names for networks, how long scans are kept, and deleting the history of a network |
| Reports | Folder, file type for lists, and whether hardware addresses and your notes about devices are included |
| Display | Text size (the whole window grows along, as far as it has room) and a 12 or 24-hour clock |
| About and privacy | Version, licences, and what leaves this PC |

If fewer scans are kept, older ones are deleted for good after the next scan of their network. A scan with changes that nobody reviewed stays, with those after it, and so do the 23 scans before the oldest one kept, which are needed to compare it with.
