autosort 3.4.0 - HOW TO BUILD
=============================

The whole program is one file: autosort.c
You only need a C compiler (GCC). No other library is required.


LINUX (GCC)
-----------

  1. Open a terminal in the folder that contains autosort.c

  2. Build:

         make

     This creates the program "autosort" in the same folder.

  3. Test it:

         ./autosort --self-test

  4. Optional - install it for all users (/usr/local/bin):

         sudo make install

  Without make, one command does the same:

         gcc -std=c17 -O2 -o autosort autosort.c

  If "make" or "gcc" is missing (Linux Mint, Ubuntu, Debian):

         sudo apt install build-essential


WINDOWS (MinGW32, 32-bit)
-------------------------

  1. Open the Command Prompt (cmd) in the folder that contains autosort.c

  2. Build:

         mingw32-make -f Makefile.mingw32

     This creates "autosort.exe" (32-bit) in the same folder.
     It runs on Windows 7, 10 and 11, 32-bit and 64-bit.

  3. Test it:

         autosort.exe --self-test

  Without mingw32-make, one command does the same:

         gcc -std=c17 -m32 -O2 -o autosort.exe autosort.c -static -lshell32

  Notes:
    * The "bin" folder of MinGW must be in the PATH, so that "gcc" and
      "mingw32-make" are found.
    * To delete the executable and start again:

         mingw32-make -f Makefile.mingw32 clean


FIRST USE
---------

  Preview (changes nothing):

      Linux:     ./autosort -p -d ~/Downloads
      Windows:   autosort.exe -p -d %USERPROFILE%\Downloads

  Sort:          the same command without -p
  By date:       add  -b date   (also: -b name, -b size)
  Undo:          autosort -u
  Help:          autosort -h

  More details: README.md
