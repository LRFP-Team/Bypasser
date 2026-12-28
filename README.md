# Bypasser

This is a developing rooting-layer system module for systematically bypassing environment detection related to LRFP for Android devices, where the abbreviation "LRFP" stands for Low-level, Rooting, Frameworks, and Plugins. 

The currently supported features are as follows. 

- [``src/action.sh``](src/action.sh) and its two subscripts (will only take effect when users install this module or click the ``action`` button in the root manager)
  - Welcome (0b0000X): Perform built-in configurations for this module. 
  - Update (0b000X0): Perform regular dynamic updates for [``src/actionA.sh``](src/actionA.sh)/[``src/actionB.sh``](src/actionB.sh), the specified generator, and the web UI, including the database. Network access to GitHub is required. 
  - Zygisk Traces (0b00X00): Deploy correct configurations for different Zygisk solutions according to the Zygisk implementation, Shamiko, NoHello, and Zygisk Assistant modules used. 
  - Generation (0b0X000): Generate relevant configurations for the following items based on the (cached) cloud database and local packages. Remove old configuration directories of HMA and its variants if the action is confirmed by users. 
    - HMA (Configurations 92 and 93): Users are required to manually import the configurations via HMA. 
    - HMA-OSS (Configuration 93): Users are required to manually import the configurations via HMA or one of its variants. 
    - Tricky Store (``${adbDirectory}/tricky_store`` -> ``${adbDirectory}/tricky_store/target.txt``): Automatically back up ``${adbDirectory}/tricky_store/target.txt`` by copying it to ``${adbDirectory}/tricky_store/target.txt.bak`` before writing to it. 
    - TEESimulator 4.x (``${adbDirectory}/teesim/config.json``): Automatically back up ``${adbDirectory}/teesim/config.json`` by copying it to ``${adbDirectory}/teesim/config.json.bak`` before writing to it. 
    - OhMyKeymint (``${adbDirectory}/omk/omkdata/injector.toml``): Automatically back up ``${adbDirectory}/omk/omkdata/injector.toml`` by copying it to ``${adbDirectory}/omk/omkdata/injector.toml.bak`` before writing to it. 
  - Shell (0bX0000): Perform some shell commands. Please check [``src/actionA.sh``](src/actionA.shh) for details. 
    - Disable sensitive applications automatically installed by Google. 
    - Handle sensitive policies and properties. 
    - Disable ``adb_root`` and enable ``selinux_hide`` if ``ksud`` is available. 
    - Check whether the kernel version involves banned strings. 
    - Check whether the ROM is signed with release keys and whether the build type is ``user``. 
    - Patch ``/etc/compatconfig/services-platform-compat-config.xml`` when one or more other modules include a non-empty ``system`` directory under their module directory. 
    - Enable the feature to hide desktop icons on devices running Android 10 or above. 
    - Enforce SELinux (Use ``setenforce 0`` to switch to permissive temporarily if necessary). 
- [``src/post-fs-data.sh``](src/post-fs-data.sh)
  - Load all the ``*.ko`` images under ``/data/adb/loader`` if ``ksud`` or ``susfs_insmod`` is available during the ``post-fs-data`` stage. 
- [``src/webroot/index.html``](src/webroot/index.html)
  - Dynamically update the shell scripts
  - Dynamically update the database
  - Dynamically update the generators
  - Import files to ``/data/adb/``
    - keybox (``*.xml``)
      - ``/data/adb/tricky_store/keybox.xml``
      - ``/data/adb/teesim/keybox.xml``
      - ``/data/adb/omk/omkdata/keybox.xml``
    - Import ``*.ko`` to ``/data/adb/loader/``

Please be aware that this module will only optimize the LRFP environments based on the current environments. 
This module will not include, install, enable, disable, or uninstall any other LRFP artifacts. 
It is highly recommended to handle the LRFP environments according to [https://github.com/LRFP-Team/LRFP/tree/main/Bypassers](https://github.com/LRFP-Team/LRFP/tree/main/Bypassers) before using this module. 

The implementation and bypassing of these environments should be challenging and complex procedures. 
Users should learn related knowledge before taking these actions. 
Relying on one-key solutions or paying others for remote or face-to-face LRFP environment implementation, detection, or bypassing without knowing the principles is incorrect. 

The updates for this module can be divided into module updates and regular updates. All module updates are stored in [``./builds/``](./builds/) instead of GitHub releases. 
Unless otherwise specified, regular updates by pressing the ``action`` button in the root manager are adequate to keep up with the latest bypassing solutions. 
Users can also use the web UI to update the specified shell script, which is also part of regular updates. 
Whether an update commit is a module update or a regular update, the time in the commit message is always based on HKT (UTC+8). 

## Build

If you want to build the module for testing purposes on your own, please use ``git clone`` to clone this repository to your local Linux device. 
It is highly recommended to use the latest Ubuntu. Running it in the Windows Subsystem for Linux (WSL) is acceptable. 
Subsequently, deploy the [Android NDK](https://github.com/android/ndk/wiki), preferably following the Android guidelines or the steps in [``build.yml``](.github/workflows/build.yml). 
Execute ``./build.sh`` in the root directory of the local repository after you check carefully and grant suitable execution permissions. 
Submit modifications via a pull request (PR) if you wish to. 

Regarding the C++ compilation for any C++ sources under [``cpp/src/``](cpp/src/), compiling with the following arguments is highly recommended. 
Please ensure that C++17 (e.g., ``-std=c++17``) or later is used during the compilation, as the code depends on the ``filesystem`` library and the ``inline`` feature. 

- ``-Wall -Wextra -Wpedantic`` can display more warnings. Normally, no errors or warnings will appear during the compilation, as long as the CPP sources are from this repository. 
- ``-static-libstdc++ -fPIE -pie`` can make the compilation products available to be run across most Android devices. 
- ``-O3``aggressively optimizes the performance of the compilation products. Use ``-O2`` instead if necessary. 

Additionally, Visual Studio with ``/W4`` can help check out some more warnings that do not appear with ``-Wall -Wextra -Wpedantic``. 
However, the compilation should fail, and the compilation products cannot run on Android devices even if the compilation succeeds. 

## Acknowledgement

Here, we express our faithful gratitude to all LRFP-related developers, especially the developers of different rooting solutions and the detailed [guidelines](https://github.com/LRFP-Team/LRFP/blob/main/Others/Links.md) for rooting-layer system module development. 

We also sincerely thank [@pumPCin](https://github.com/pumPCin) for providing old configuration directories of HMA and its variants in [https://github.com/pumPCin/HMAL/issues/50](https://github.com/pumPCin/HMAL/issues/50). 

## Declarement

Except for [``cpp/src/generate.cpp``](cpp/src/generate.cpp), all the sources under [``cpp/src/``](cpp/src/) are written by Generative Artificial Intelligence (GenAI). 
Except for these sources, files brought from the Magisk module template, and ``nlohmann::json``, all the files are written by humans using Windows Notepad, Visual Studio, and VS Code. 
The files written by humans will be verified by GenAI before being pushed to GitHub. 

## Licensing

This repository is under the ``GPL-3.0`` license. 
You can regard this repository as an alternative rooting-layer system module template or a template GitHub repository for rooting-layer system module development. 
The A/B architecture is implemented for the dynamic updating of ``action``. 

## Warning

Since the project is still under development, please do not install this module in the production environment until this warning is removed. 
Please review the repository before using any LRFP artifacts. 
By using this module, you acknowledge that you have read this README. The LRFP team and upstream developers are not liable for any direct or indirect losses arising therefrom. 
