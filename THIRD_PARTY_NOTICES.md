# Research and third-party notices

The module uses the Hex-Rays IDA SDK supplied by the builder. No SDK, IDA binaries,
reference disassemblers or NVIDIA images are bundled with the source distribution.

## Falcon encoding data

Encoding values and instruction names were checked against
[envytools](https://github.com/envytools/envytools/tree/f102b823), particularly
`envydis/falcon.c` and the Falcon hardware documentation. The dispatch builder,
operand representation and IDA adapter are implemented here in C++.

Copyright (C) 2010-2011 Marcelina Kościelnicka <mwk@0x04.net>
All Rights Reserved.

Permission is hereby granted, free of charge, to any person obtaining a
copy of this software and associated documentation files (the "Software"),
to deal in the Software without restriction, including without limitation
the rights to use, copy, modify, merge, publish, distribute, sublicense,
and/or sell copies of the Software, and to permit persons to whom the
Software is furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice (including the next
paragraph) shall be included in all copies or substantial portions of the
Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.  IN NO EVENT SHALL
THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR
OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE,
ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR
OTHER DEALINGS IN THE SOFTWARE.

## Other references

- [Ghidra-Rare Falcon](https://github.com/aleph-void/AV-Ghidra-SLEIGH-NVIDIA-Falcon)
  at `bbe4fa4`, derived from [marysaka's module](https://github.com/marysaka/ghidra_falcon).
  Its external test driver is compiled locally by the optional differential test.
  The supplied checkout retains its original notices.
- [Faucon](https://github.com/vbe0201/faucon) at `e7297b91` and the
  [xpu-forge Falcon module](https://github.com/xpu-forge/ghidra-falcon) at
  `8e4c949` provided additional encoding references. Neither is linked or vendored.
- The corpus baseline records identifiers and summary fingerprints. Firmware and
  associated extraction metadata remain in the user's external collection.
