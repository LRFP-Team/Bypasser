#!/system/bin/sh
readonly EXIT_SUCCESS=0
readonly EXIT_FAILURE=1
readonly ModuleID="bypasser"
readonly ModuleDirectoryPath="$(dirname "$0")"
readonly AdbDirectoryPath="/data/adb"
readonly LoaderDirectoryPath="${AdbDirectoryPath}/loader"

function clearCaches
{
	sync && echo 3 > /proc/sys/vm/drop_caches
	return $?
}

function setPermissions
{
	returnStatus=${EXIT_SUCCESS}
	if [ -n "$(find . -type d -exec chmod 555 {} \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [ -n "$(find . -type f ! -name "*.sh" -exec chmod 444 {} \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [ -n "$(find . -type f -name "*.sh" -exec chmod 544 {} \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if ! chown -R root:root ".";
	then
		returnStatus=${EXIT_FAILURE}
	fi
	return ${returnStatus}
}

clearCaches > /dev/null 2>&1
chmod 755 "${ModuleDirectoryPath}" 2>/dev/null && cd "${ModuleDirectoryPath}" 2>/dev/null
if [[ $? -eq ${EXIT_SUCCESS} && "$(basename -- "$(pwd)")" == "${ModuleID}" ]];
then
	setPermissions > /dev/null 2>&1
	if command -v ksud >/dev/null 2>&1;
	then
		for koFilePath in "${LoaderDirectoryPath}"/*.ko;
		do
			[ -f "${koFilePath}" ] || continue
			ksud insmod "${koFilePath}"
		done
	elif command -v susfs_insmod >/dev/null 2>&1;
	then
		for koFilePath in "${LoaderDirectoryPath}"/*.ko;
		do
			[ -f "${koFilePath}" ] || continue
			susfs_insmod "${koFilePath}"
		done
	fi
	setPermissions > /dev/null 2>&1 && chmod 755 "${ModuleDirectoryPath}" 2>/dev/null
else
	exit ${EXIT_FAILURE}
fi
clearCaches > /dev/null 2>&1
exit ${EXIT_SUCCESS}
