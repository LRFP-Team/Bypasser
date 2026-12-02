# Bypasser

This is a developing rooting-layer system module for systematically bypassing environment detection related to LRFP for Android devices, where the abbreviation "LRFP" stands for Low-level, Rooting, Frameworks, and Plugins. 

The currently supported features are as follows. 

- ``action.sh`` and its two subscripts (will only take effect when users install this module or click the ``action`` button in the root manager)
  - Welcome (0b0000X): Perform built-in configurations for this module. 
  - Update (0b000X0): Perform regular dynamic updates for ``actionA.sh``/``actionB.sh``, the specified generator, and the web UI, including the database. Network access to GitHub is required. 
  - Zygisk Traces (0b00X00): Deploy correct configurations for different Zygisk solutions according to the Zygisk implementation, Shamiko, NoHello, and Zygisk Assistant modules used. 
  - Generation (0b0X000): Generate relevant configurations for the following items based on the (cached) cloud database and local packages. Remove old configuration directories of HMA and its variants if the action is confirmed by users. 
    - HMA (Configurations 92 and 93): Users are required to manually import the configurations via HMA. 
    - HMA-OSS (Configuration 93): Users are required to manually import the configurations via HMA or one of its variants. 
    - Tricky Store (``${adbDirectory}/tricky_store`` -> ``${adbDirectory}/tricky_store/target.txt``): Automatically back up ``${adbDirectory}/tricky_store/target.txt`` by copying it to ``${adbDirectory}/tricky_store/target.txt.bak`` before writing to it. 
    - TEESimulator 4.x (``${adbDirectory}/teesim/config.json``): Automatically back up ``${adbDirectory}/teesim/config.json`` by copying it to ``${adbDirectory}/teesim/config.json.bak`` before writing to it. 
    - OhMyKeymint (``${adbDirectory}/omk/omkdata/injector.toml``): Automatically back up ``${adbDirectory}/omk/omkdata/injector.toml`` by copying it to ``${adbDirectory}/omk/omkdata/injector.toml.bak`` before writing to it. 
  - Shell (0bX0000): Perform some shell commands. Please check ``actionA.sh`` for details. 
    - Disable sensitive applications automatically installed by Google. 
    - Handle sensitive policies and properties. 
    - Disable ``adb_root`` and enable ``selinux_hide`` if ``ksud`` is available. 
    - Check whether the kernel version involves banned strings. 
    - Check whether the ROM is signed with release keys and whether the build type is ``user``. 
    - Patch ``/etc/compatconfig/services-platform-compat-config.xml``. 
    - Enable the feature to hide desktop icons on devices running Android 10 or above. 
    - Enforce SELinux (Use ``setenforce 0`` to switch to permissive temporarily if necessary). 
- ``post-fs-data.sh``
  - Load all the ``*.ko`` images under ``/data/adb/loader`` if ``ksud`` or ``susfs_insmod`` is available during the ``post-fs-data`` stage. 
- ``webroot``
  - Dynamically update the shell scripts
  - Dynamically update the database
  - Dynamically update the generators
  - Import files to ``/data/adb/``
    - keybox (*.xml)
      - ``/data/adb/tricky_store/keybox.xml``
      - ``/data/adb/teesim/keybox.xml``
      - ``/data/adb/omk/omkdata/keybox.xml``
    - Import *.ko to ``/data/adb/loader/``

Please be aware that this module will only optimize the rooting and injection environments based on the current environments. 
This module will not include, install, enable, disable, or uninstall any other modules or plugins. 
It is highly recommended to handle the environments according to [https://github.com/LRFP-Team/LRFP/tree/main/Bypassers](https://github.com/LRFP-Team/LRFP/tree/main/Bypassers) before using this module. 
For users using KernelSU or one of its variants, patching ``/etc/compatconfig/services-platform-compat-config.xml`` will only take effect if a metamodule is installed. 
Meanwhile, please only install a metamodule when other rooting-layer system modules require modification of the ``/system`` partition. 

The implementation and bypassing of these environments should be challenging and complex procedures. 
Users should learn related knowledge before taking these actions. 
Relying on one-key solutions or paying others for remote or face-to-face LRFP environment implementation, detection, or bypassing without knowing the principles is incorrect. 

The updates for this module can be divided into module updates and regular updates. All module updates are written in [./builds](./builds) instead of GitHub releases. 
Unless otherwise specified, regular updates by pressing the ``action`` button in the root manager are adequate to keep up with the latest bypassing solutions. 
Users can also use the web UI to update the specified shell script, which is also part of regular updates. 
Whether an update commit is a module update or a regular update, the time in the commit message is always based on HKT (UTC+8). 

## Build

If you want to build the module for testing purposes on your own, please use ``git clone`` to clone this repository to your local device. 
Execute ``./build.sh`` in the root directory of the local repository after you check carefully and grant suitable execution permissions. 
Submit modifications via a pull request (PR) if you wish to. 

Regarding the C++ compilation, [Android C++ compilers](https://github.com/android/ndk/wiki) (that are adapted to your Android device) should be used to compile. 
For additional compilation warnings and information, please consider ``g++`` with ``-Wall -Wextra -Wpedantic`` or Visual Studio with ``/W4``. However, the binaries produced may not run on Android devices. 
Anyway, no matter what the compiler is, please ensure that C++17 (e.g., ``-std=c++17``) or later is used during the compilation, as the code depends on the ``filesystem`` library and the ``inline`` feature. 

## Acknowledgement

Here, we express our faithful gratitude to all LRFP-related developers, especially the developers of different rooting solutions and the detailed [guidelines](https://github.com/LRFP-Team/LRFP/blob/main/Others/Links.md) for rooting-layer system module development. 

We also sincerely thank [@pumPCin](https://github.com/pumPCin) for providing old configuration directories of HMA and its variants in [https://github.com/pumPCin/HMAL/issues/50](https://github.com/pumPCin/HMAL/issues/50). 

## Declarement

Except for ``generate.cpp``, all the sources under ``cpp/src`` are written by Generative Artificial Intelligence (GenAI). 
Except for these sources, files brought from the Magisk module template, and ``nlohmann::json``, all the files are written by humans using Windows Notepad and Visual Studio. 

## Licensing

This repository is under the ``GPL-3.0`` license. 
You can regard this repository as an alternative rooting-layer system module template or a template GitHub repository for rooting-layer system module development. 
The A/B architecture is implemented for the dynamic updating of ``action``. 

## Warning

Since the project is still under development, please do not install this module for daily use until this warning is removed. 
