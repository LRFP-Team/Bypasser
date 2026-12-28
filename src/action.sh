#!/system/bin/sh
readonly EXIT_SUCCESS=0
readonly EXIT_FAILURE=1
readonly EOF=255
readonly CurrentScriptFileName="action.sh"
readonly AdbDirectoryPath="/data/adb"
readonly ModuleDirectoryPath="${AdbDirectoryPath}/modules"
readonly ModuleUpdateDirectoryPath="${AdbDirectoryPath}/modules_update"
readonly ModuleID="bypasser"
readonly DirectoryPermission="700"
readonly FilePermission="400"
readonly ExecutionPermission="500"
readonly WebrootDirectoryName="webroot"
readonly WebrootDirectoryPath="${WebrootDirectoryName}"
readonly ActionPropFileName="action.prop"
readonly ActionPropFilePath="${WebrootDirectoryPath}/${ActionPropFileName}"
readonly DefaultAB="A"
readonly ModuleName="Bypasser"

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
currentAB="$(cat "${ActionPropFilePath}" 2>/dev/null)"
if [ "A" != "${currentAB}" ] && [ "B" != "${currentAB}" ] && ! { mkdir -p "${WebrootDirectoryPath}" && echo "${DefaultAB}" > "${ActionPropFilePath}" && currentAB="${DefaultAB}"; } >/dev/null 2>&1
then
	echo "[Fatal] Failed to read a correct action slot from \"${ActionPropFilePath}\" or recovered. " >&2
	echo "[Info] Please try to flash the latest version of the ${ModuleName} rooting-layer system module. " >&2
	exit ${EOF}
fi
currentActionFilePath="action${currentAB}.sh"
if ! { [ -f "${currentActionFilePath}" ] && [ -x "${currentActionFilePath}" ]; };
then
	echo "[Fatal] The child shell script \`\`${currentActionFilePath}\`\` was missing or not executable. " >&2
	echo "[Info] Please try to swap the action slot or flash the latest version of the ${ModuleName} rooting-layer system module. " >&2
	exit ${EOF}
fi
if ! sh -n "${currentActionFilePath}" > /dev/null 2>&1;
then
	echo "[Fatal] The child shell script \`\`${currentActionFilePath}\`\` failed to pass the local shell syntax check (sh). " >&2
	echo "[Info] Please try to swap the action slot or flash the latest version of the ${ModuleName} rooting-layer system module. " >&2
	exit ${EOF}
fi
sh "${currentActionFilePath}" "$@"
exitStatus=$?
setBypasserPermissions > /dev/null 2>&1
clearCaches > /dev/null 2>&1
exit ${exitStatus}
