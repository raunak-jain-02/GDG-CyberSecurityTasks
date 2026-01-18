Google Developer Group(GDG) CyberSecurity Tasks
By: Raunak Jain(25BYB0262)

Task -1A (a)

First, we looked at the encoded messages we got from the app.py python file.
oopsies :( not the real flag lol, keep looking! And wait, what if there are hidden files in the directory woah…

The second one gives us a hint ‘if there are hidden files in the directory’  , so i used ‘dir /a’ , i saw it has a .git file and i used git commands like git log and git status to review the previous commits if any file was deleted or any text was changed in the file.

Found out in the commit:- 
0dc4590e480586e7231ee452afd622b95ad6821f
Author: root <root@kali.kali>
Date:   Wed Dec 31 15:25:32 2025 +0530
Remove config file (oops, committed secrets!)

Flag was given as:- gdg{sw1ss_

Task - 1A (b)

For the second task, we were given with a ‘heheheha.png’ file and we need to find the flag fragment 2. We installed zsteg tool using ‘gem install zsteg’
We used the tool zsteg in the Google cloud Shell. Using the command ‘zsteg heheheha.png’. 

We got the output as:- 
zsteg heheheha.png
imagedata           .. text: "jjjfff\t\t\t"
b1,rgb,lsb,xy       .. text: "10:armykn1f3_"

Flag was given as:- armykn1f3_

Task - 1A (c)

For the Third fragment, we had to scan 3000 QR codes, in these only one qr code contains the real flag. Instead of doing it manually, we used python script using libraries like cv2 , etc to automate the scanning and not doing manually.

Python Script:- 
import os
import cv2
import re
from pyzbar.pyzbar import decode
from collections import defaultdict

folder = "qr"
found = defaultdict(list)
files = sorted(os.listdir(folder))
for idx, file in enumerate(files, start=1):
    if file.lower().endswith((".png", “jpg", ".jpeg")):
        path = os.path.join(folder, file)
        img = cv2.imread(path)
        decoded = decode(img)
        for obj in decoded:
            text = obj.data.decode("utf-8").strip()
            normalized = re.sub(r"\s*\(scan\s*#\d+\)", "", text)
            found[normalized].append((idx, file))

print("Unique message:\n")
for msg, locations in found.items():
    if len(locations) == 1:
        print("Message:", msg)
        print("Appears in scan:", locations[0][0])
        print("File name:", locations[0][1])

After running this script, we got the output as:- 
	Unique messages and their scan locations:
Message: PDwtLS0tcGFydDM9Z2cxb2x9LS0tLT4+
Appears in scan: 1076
File name: qr_1967.png

We can see, the format of the message is encoded, so we decoded it using the Base64 decoder, and we get the output as:- <<----part3=gg1ol}---->>

Flag was given as:- gg10l
After combining all the 3 Flag Fragments: gdg{sw1ss_ , armykn1f3_ , gg10l}

Summary: 

In this whole task, the first two tasks were easy, but in the 3rd task I found it somewhat difficult as I was facing many errors in the python script but at the end, took help from ChatGPT and Gemini and then was finally able to get the answer.


Task - 1B : apple_pi3

In this task, we were provided with a “apple_pi3” file, firstly uploaded it to the cloud shell. And then we make it executable by ‘chmod +x apple_pie’ , but when we tried to execute it ‘./apple_pie’ , It gave an error as ‘cannot execute: required file not found’ . 

Then we checked the architecture of the file by ‘file apple_pie’ , which gave us:- “apple_pie: ELF 32-bit LSB pie executable, Intel 80386, version 1 (SYSV), dynamically linked, interpreter /lib/ld-linux.so.2, BuildID[sha1]=4ae152ab43fb716ff3ef142fd0257532b6811ddd, for GNU/Linux 3.2.0, not stripped” , Whenever we try to run a ELF file on an x64 file system it gives this error.

Since we cannot execute it, but still we can analyse it by ‘strings apple_pie’ , this command is used for extracting readable text from binary files. I got this:
=== The Elusive PIE ===
Enter password: not_the_password
Wrong password... but maybe there's still a way in.
Say something to the program:
You found the hidden treasure: %s

Also got some classic XOR strings like:  bab~ , U4@Z , 6}ui , 54q` , aZijf

Tried XOR Brute on the file apple_pie , i got a python script using the help of ChatGPT:
data = ["bab~", "U4@Z", "6}ui", "54q`", "aZijf"]
for key in range(1, 128):	
    			decoded = ""
    			try:
        			for s in data:
            			for c in s:
                				decoded += chr(ord(c) ^ key)
        					if "gdg" in decoded.lower() or "flag" in  decoded.lower():
            					print(f"Key {key}: {decoded}")
    			except:
       	 			Pass

I got the output as: 
	Key 5: gdg{P1E_3xpl01ted_loc
Key 37: GDG[peXPLTEDLOC
       
Since the format was in gdg{} , so we ignored Key 37 and i got our flag as:
gdg{P1E_3xplo1ted_loc

Summary:

In this task, I found it difficult to make a XOR script for finding the real flag fragment, learned how to find data from binary files, and how to make a XOR script for finding things.

