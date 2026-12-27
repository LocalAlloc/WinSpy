
# WinSpy

This is a malware I created during my inactivity of over 2 years from the malware community.

## Table of Contents

- [Sources](#sources)
- [Small Note By The Author](#small-note-by-the-author)
- [Disclaimer](#disclaimer)
- [File Explanation](#file-explanation)
- [Donate](#Donate-and-Contact)

---

## Sources

*Thanks so much for making this code free to use! ❤️*

- [EfiGuard](https://github.com/mattiwatti/efiguard)
- [r77-rootkit](https://github.com/bytecode77/r77-rootkit) — *(Dead now :()*
- [Chaos-Rootkit](https://github.com/ZeroMemoryEx/Chaos-Rootkit)
- [al-khaser](https://github.com/ayoubfaouzi/al-khaser)

---

## Small Note By The Author

This malware was created by LocalAll0c. A small recount of the malware. It is based on a "r77" like rootkit. It has overall 2 rootkits.

One's the usermode rootkit and one's the kernel mode rootkit. It pretends to only be a usermode rootkit. To trick AV/EDR Solutions. What it truly hides.

Is truly dark. Underneath the hood it runs an "al-khaser" like test system.That evaluates the system it's running in. If the deems the system to be too risky.

It has an intelligent system with a rating of 0 to 100. If it exceeds 60.

It cleanly exits, and uninstalls itself. If all the tests have passed. The second actual stage begins. It checks if it can load a driver. (Running in handicap mode or not.)

Handicap mode is a mode developed to run in a system with only the usermode rootkit. There's not much activity. No actual payloads are run. This is turned on if HVCI is enabled.

If only secure boot is present it can load the driver but not the bootkit. So it's like a secondary handicap mode. For now implementation only enables a fallback handicap mode.

If handicap mode is turned off. It loads a driver into kernel memory, it uses a BYOVD Vulnerability. With advanced signature scanning. to temporarily disable DSE.

Tests show that this successfully manages to evade PatchGuard. If the driver is not actively performing Process hiding. Everything else seems to run normally.

After a reboot, it installs a bootkit. That now handles driver loading. It deals with patchguard, and it's completely bypassed. We have no exceptions there.

The program heavily relies on the driver for almost all tasks, process hiding, etc.. This is so good. We even managed to fool ZwQueryInformationProcess.

Finally handicap mode or not the program loads a stealth miner. The most impressive feature of this malware is not the UAC Bypass techniques, AV/EDR Unhooking.

Killing all callbacks or ETW. In my opinion it's the distributed watchdog it implements. It works kind of like a ping p0ng game. The reflective DLL injected into every process.

Becomes a part of the malware. Resurrecting the malware if it dies. It is scattered into every process randomly. Even I don't know which process the malware selects. This is implemented with 0 CPU Overhead!(I mean maybe lol?)

There may be a lot of bugs in the source code. I may not be perfect in my work. But all the features mentioned above have been tested thoroughly. (Compile and try it yourself :DD)

I do not want to use the word complete yet. Because the world is full knowledge waiting to be implemented. (HAHA I LIKE BEING HUMBLE)

So far this is the work I have been able to produce.

---

## Disclaimer

Whatever I wrote might be a overhaul. So verify it yourself.

The Creator is not responsible for any "illegal" use of this code. It is purely for educational purposes **only**.

The code contains dangerous features which have been disabled. Don't run any code that you don't understand. The Creator is not responsible for any damage caused to your machine. 

But compiling this is also not that easy. So if you can compile it you understand it. And we have no legal problems :DD

---

## File Explanation.

the docs folder contains the actual malware source code. It includes the main solution file. Compile it with Visual Studio 2022. 

It is missing a few resources like the icon file and stuff. Not too much of a bother right?


The EFIGUARD folder contains the compiled efi files for the so mentioned bootkit. It is modified to suit the purpose you might as well check the source if your that much of a nerd. 

the driver folder is the ring0 rootkit. It is quite handy. I have also attached a controller so it can be used to steer the driver. 

the roo2du folder contains the ring1 rootkit(The dll file. Taken from the r77 rootkit. modified a bit to host the watchdog. And a bit more modifications.)

## Donate and Contact 

## (Please make sure to mention my name. And donate if you ever use this code. Changes and improvements are welcomed from anyone. Text me in discord ❤️)

Monero : 49xzTsGU2tYQEEpnD1cTzwTLv7kzgnvmJXPsvkQ5gfm9VZ52aCVKbfFGU9GXhrFfqeAQp8ewMTtHRPC7t3PvS5zD5fQx2ks
discord : peculiar_boy

