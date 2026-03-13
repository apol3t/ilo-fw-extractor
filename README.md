# iLO3/iLO4 Firmware Extractor

This repository provides a focused toolkit to extract and analyze HP iLO 3 and iLO 4 firmware images. It is an updated, Python 3 compatible version of the original iLO4 toolbox developed by Airbus Seclab, with extended support for iLO 3 firmware.

## Features
* **Python 3 Support:** Fully ported to work with modern Python 3 environments.
* **iLO 3 Compatibility:** Added dynamic brute-force scanning to locate and extract images from older iLO 3 firmware formats where the standard HPIMAGE magic header is missing.
* **IDA Pro Integration:** Includes a Ruby script to parse the ELF `.secinfo` and `.boottable` sections, generating an IDA Pro Python script to automatically load the firmware segments into memory.

## Files Included
* `ilo4lib.py`: Core library containing structures, constants, and decompression algorithms.
* `ilo3_4_extract.py`: The main extraction script supporting both iLO 4 and iLO 3 firmware images.
* `dissection.rb`: Ruby script for parsing ELF structures and generating IDA Pro loader scripts.

## Usage

To extract a firmware image:
```bash
python ilo3_4_extract.py <path_to_firmware.bin> <output_directory>
```

To parse the ELF file and generate IDA Pro scripts:
```bash
ruby dissection.rb <path_to_extracted_elf_file>
```

## Credits & License
This project is based on the [ilo4_toolbox](https://github.com/airbus-seclab/ilo4_toolbox) originally created by Airbus Seclab.

Licensed under the **GNU General Public License v2.0 (GPLv2)**. See the `LICENSE` file for more details.