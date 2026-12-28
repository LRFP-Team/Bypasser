#!/system/bin/sh
readonly EXIT_SUCCESS=0
readonly EXIT_FAILURE=1
readonly EOF=255
readonly CurrentScriptFileName="post-fs-data.sh"
readonly AdbDirectoryPath="/data/adb"
readonly ModuleDirectoryPath="${AdbDirectoryPath}/modules"
readonly ModuleUpdateDirectoryPath="${AdbDirectoryPath}/modules_update"
readonly ModuleID="bypasser"
readonly DirectoryPermission="700"
readonly FilePermission="400"
readonly ExecutionPermission="500"
readonly LoaderDirectoryPath="${AdbDirectoryPath}/loader"

getBypasserDirectoryPath()
{
	case "$0" in
		-*)
			argument0="./$0"
			;;
		*)
			argument0="$0"
			;;
	esac
	logicalBypasserDirectoryPath="$(CDPATH= cd "$(dirname "${argument0}")" && pwd)"
	physicalBypasserDirectoryPath="$(CDPATH= cd "$(dirname "${argument0}")" && pwd -P)"
	if [ "${logicalBypasserDirectoryPath}" = "${physicalBypasserDirectoryPath}" ] && [ "$(basename "${argument0}")" = "${CurrentScriptFileName}" ];
	then
		if [ "${physicalBypasserDirectoryPath}" = "${ModuleDirectoryPath}/${ModuleID}" ];
		then
			echo "${ModuleDirectoryPath}/${ModuleID}"
			return ${EXIT_SUCCESS}
		elif [ "${physicalBypasserDirectoryPath}" = "${ModuleUpdateDirectoryPath}/${ModuleID}" ];
		then
			echo "${ModuleUpdateDirectoryPath}/${ModuleID}"
			return ${EXIT_SUCCESS}
		else
			return ${EXIT_FAILURE}
		fi
	else
		return ${EXIT_FAILURE}
	fi
}

clearCaches()
{
	sync && echo 3 > /proc/sys/vm/drop_caches
	return $?
}

setBypasserPermissions()
{
	returnStatus=${EXIT_SUCCESS}
	if ! chown -R root:root ".";
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [ -n "$(find . -type d -exec chmod "${DirectoryPermission}" "{}" \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [ -n "$(find . -type f ! -name "*.sh" -exec chmod "${FilePermission}" "{}" \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	if [ -n "$(find . -type f -name "*.sh" -exec chmod "${ExecutionPermission}" "{}" \; 2>&1)" ];
	then
		returnStatus=${EXIT_FAILURE}
	fi
	return ${returnStatus}
}

if ! bypasserDirectoryPath="$(getBypasserDirectoryPath 2>/dev/null)";
then
	echo "[Fatal] This script is on an unusual path or is executed incorrectly. " >&2
	exit ${EOF}
fi
if ! { chmod "${DirectoryPermission}" "${bypasserDirectoryPath}" && cd "${bypasserDirectoryPath}"; } >/dev/null 2>&1;
then
	echo "[Fatal] The current working directory is \"$(pwd)\", which is unexpected. " >&2
	exit ${EOF}
fi
clearCaches > /dev/null 2>&1
setBypasserPermissions > /dev/null 2>&1
exitStatus=${EXIT_SUCCESS}
if [ -d "${LoaderDirectoryPath}" ];
then
	if command -v ksud >/dev/null 2>&1;
	then
		if chmod "${DirectoryPermission}" "${LoaderDirectoryPath}" >/dev/null 2>&1;
		then
			for koFilePath in "${LoaderDirectoryPath}"/*.ko;
			do
				[ -f "${koFilePath}" ] && { ! { chmod "${FilePermission}" "${koFilePath}" && ksud insmod "${koFilePath}"; }; } && exitStatus=${EXIT_FAILURE}
			done
		else
			echo "[Error] Failed to set the permission of \"${LoaderDirectoryPath}\" to ${DirectoryPermission}. " >&2
			exitStatus=${EXIT_FAILURE}
		fi
	elif command -v susfs_insmod >/dev/null 2>&1;
	then
		if chmod "${DirectoryPermission}" "${LoaderDirectoryPath}" >/dev/null 2>&1;
		then
			for koFilePath in "${LoaderDirectoryPath}"/*.ko;
			do
				[ -f "${koFilePath}" ] && { ! { chmod "${FilePermission}" "${koFilePath}" && susfs_insmod "${koFilePath}"; }; } && exitStatus=${EXIT_FAILURE}
			done
		else
			echo "[Error] Failed to set the permission of \"${LoaderDirectoryPath}\" to ${DirectoryPermission}. " >&2
			exitStatus=${EXIT_FAILURE}
		fi
	fi
fi
setBypasserPermissions > /dev/null 2>&1
clearCaches > /dev/null 2>&1
exit ${exitStatus}
