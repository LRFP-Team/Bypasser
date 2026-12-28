from os import chdir, chmod, makedirs, name, remove, sep, walk
from os.path import abspath, dirname, isdir, isfile, join, relpath, splitext
from sys import argv, exit, stderr as sysStderr
from codecs import lookup
from collections import OrderedDict
from datetime import datetime
from enum import IntEnum
from getpass import getpass
from hashlib import sha512
from importlib import import_module
from json import dump, loads
from re import compile
from subprocess import CompletedProcess, PIPE, Popen, TimeoutExpired
from time import sleep, time_ns
from urllib.parse import urlsplit
from zipfile import ZipFile, ZipInfo


class DatabaseManager:
	__DefaultDatabaseFilePath = "database.json"
	__DefaultConnectionTimeout = 10
	__DefaultEncoding = "utf-8"
	__Caches = {}
	__Pattern = compile("^[A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+$")
	__PaginationPlaceholder = "{page}"
	__get = None
	__SpanPattern = compile("<span[^<>]*>([A-Za-z][A-Za-z0-9_]*(?:\\.[A-Za-z][A-Za-z0-9_]*)+)</span>")
	__MajorVersion = 3
	def __init__(self:object, databaseFilePath:str = __DefaultDatabaseFilePath, connectionTimeout:int|float = __DefaultConnectionTimeout, encoding:str = __DefaultEncoding) -> object:
		self.__databaseFilePath = databaseFilePath if isinstance(databaseFilePath, str) else DatabaseManager.__DefaultDatabaseFilePath
		self.__connectionTimeout = connectionTimeout if isinstance(connectionTimeout, (int, float)) and 0 < connectionTimeout <= 2147483 else DatabaseManager.__DefaultConnectionTimeout
		try:
			lookup(encoding)
			self.__encoding = encoding
		except Exception:
			self.__encoding = DatabaseManager.__DefaultEncoding
		self.__database = None
		DatabaseManager.__get = None
	@staticmethod
	def loadCacheFile(cacheFilePath:str, encoding:str = __DefaultEncoding, error:str = "ignore") -> bool:
		action = error.lower() if isinstance(error, str) else "ignore"
		try:
			with open(cacheFilePath, "r", encoding = encoding) as f:
				caches = loads(f.read())
			for key, value in caches.items():
				if isinstance(key, str) and key not in DatabaseManager.__Caches:
					if isinstance(value, str):
						DatabaseManager.__Caches[key] = value.encode(encoding, errors = "ignore")
					elif isinstance(value, bytes):
						DatabaseManager.__Caches[key] = value
			if action != "silent":
				print("Successfully load caches from {0}. ".format(repr(cacheFilePath)))
			return True
		except Exception as e:
			if action.startswith("print"):
				print("Failed to load caches from {0} due to {1}. ".format(repr(cacheFilePath), repr(e)))
			if action.endswith("raise"):
				raise e
			elif action.endswith("return"):
				return e
			elif action.endswith("succeed"):
				return True
			else:
				return False
	def __getVersionString(self:object) -> str:
		if isinstance(self.__database, dict):
			stack, keyCounts = [(value, 1) for value in reversed(self.__database.values())], [DatabaseManager.__MajorVersion, len(self.__database)]
			while stack:
				element, level = stack.pop()
				if isinstance(element, dict):
					level += 1
					while len(keyCounts) <= level:
						keyCounts.append(0)
					keyCounts[level] += len(element)
					stack.extend((child, level) for child in reversed(element.values()))
			timestamp = time_ns()
			return "{0}+HKT{1}{2:09d}".format(".".join(str(keyCount) for keyCount in keyCounts), datetime.fromtimestamp(timestamp // 1000000000).strftime("%Y%m%d%H%M%S"), timestamp % 1000000000)
		else:
			return str(DatabaseManager.__MajorVersion)
	def load(self:object) -> tuple:
		try:
			with open(self.__databaseFilePath, "r", encoding = self.__encoding) as f:
				self.__database = loads(f.read())
			if isinstance(self.__database, dict):
				initializedKeys, removedKeyCounts, removedValueCount = set(), {}, 0
				
				# First-level #
				for key in tuple(self.__database.keys()):
					if not (
						(key in ("C", "N", "T") and isinstance(self.__database[key], dict))
						or (key in ("D", "M", "S") and isinstance(self.__database[key], list))
						or (key in ("U", "V") and isinstance(self.__database[key], str))
					):
						del self.__database[key]
						removedKeyCounts.setdefault(0, 0)
						removedKeyCounts[0] += 1
				
				# Second-level #
				if "C" in self.__database and isinstance(self.__database["C"], dict):
					if "" in self.__database["C"] and isinstance(self.__database["C"][""], list):
						for i in range(len(self.__database["C"][""]) - 1, -1, -1):
							if not (isinstance(self.__database["C"][""][i], str) and DatabaseManager.__Pattern.match(self.__database["C"][""][i])):
								del self.__database["C"][""][i]
								removedValueCount += 1
					else:
						self.__database["C"][""] = []
						initializedKeys.add("C ")
					if "_" in self.__database["C"] and isinstance(self.__database["C"]["_"], dict):
						for key in tuple(self.__database["C"]["_"].keys()):
							if isinstance(key, str) and len(key) == 1 and 'A' <= key <= 'Z' and isinstance(self.__database["C"]["_"][key], list):
								for i in range(len(self.__database["C"]["_"][key]) - 1, -1, -1):
									if not (isinstance(self.__database["C"]["_"][key][i], str) and DatabaseManager.__Pattern.match(self.__database["C"]["_"][key][i])):
										del self.__database["C"]["_"][key][i]
										removedValueCount += 1
							else:
								del self.__database["C"]["_"][key]
								removedKeyCounts.setdefault(2, 0)
								removedKeyCounts[2] += 1
					else:
						self.__database["C"]["_"] = {}
						initializedKeys.add("C_")
					for key in tuple(self.__database["C"].keys()):
						if isinstance(key, str):
							if len(key) == 1 and 'A' <= key <= 'Z' and isinstance(self.__database["C"][key], list):
								# Compatible with Version 3.6.x ($C_X$) #
								self.__database["C"]["_"].setdefault(key, [])
								for value in self.__database["C"][key]:
									if isinstance(value, str) and DatabaseManager.__Pattern.match(value):
										self.__database["C"]["_"][key].append(value)
									else:
										removedValueCount += 1
								del self.__database["C"][key]
							elif DatabaseManager.__Pattern.match(key):
								# Compatible with Version 3.6.x ($C$) #
								self.__database["C"][""].append(key)
								del self.__database["C"][key]
							elif key not in ("", "_"):
								del self.__database["C"][key]
								removedKeyCounts.setdefault(1, 0)
								removedKeyCounts[1] += 1
						else:
							del self.__database["C"][key]
							removedKeyCounts.setdefault(1, 0)
							removedKeyCounts[1] += 1
					self.__database["C"][""].sort()
					for i in range(len(self.__database["C"][""]) - 1, 0, -1):
						if self.__database["C"][""][i - 1] == self.__database["C"][""][i]:
							del self.__database["C"][""][i]
					for key in self.__database["C"]["_"].keys():
						self.__database["C"]["_"][key].sort()
						for i in range(len(self.__database["C"]["_"][key]) - 1, 0, -1):
							if self.__database["C"]["_"][key][i - 1] == self.__database["C"]["_"][key][i]:
								del self.__database["C"]["_"][key][i]
				else:
					self.__database["C"] = {"":[], "_":{}}
					initializedKeys.add("C")
				if "D" in self.__database and isinstance(self.__database["D"], list):
					for i in range(len(self.__database["D"]) - 1, -1, -1):
						if not (isinstance(self.__database["D"][i], str) and DatabaseManager.__Pattern.match(self.__database["D"][i])):
							del self.__database["D"][i]
							removedValueCount += 1
					self.__database["D"].sort()
					for i in range(len(self.__database["D"]) - 1, 0, -1):
						if self.__database["D"][i - 1] == self.__database["D"][i]:
							del self.__database["D"][i]
				else:
					self.__database["D"] = []
					initializedKeys.add("D")
				if "M" in self.__database and isinstance(self.__database["M"], list):
					for i in range(len(self.__database["M"]) - 1, -1, -1):
						if not (isinstance(self.__database["M"][i], str) and DatabaseManager.__Pattern.match(self.__database["M"][i])):
							del self.__database["M"][i]
							removedValueCount += 1
					self.__database["M"].sort()
					for i in range(len(self.__database["M"]) - 1, 0, -1):
						if self.__database["M"][i - 1] == self.__database["M"][i]:
							del self.__database["M"][i]
				else:
					self.__database["M"] = []
					initializedKeys.add("M")
				if "N" in self.__database and isinstance(self.__database["N"], dict):
					for key, value in tuple(self.__database["N"].items()):
						if isinstance(key, str) and DatabaseManager.__Pattern.match(key) and isinstance(value, dict):
							for subKey, subValue in tuple(value.items()):
								if not (isinstance(subKey, str) and DatabaseManager.__Pattern.match(subKey) and isinstance(subValue, bool)):
									del self.__database["N"][key][subKey]
									removedValueCount += 1
						else:
							del self.__database["N"][key]
							removedValueCount += 1
				else:
					self.__database["N"] = {}
					initializedKeys.add("N")
				if "S" in self.__database and isinstance(self.__database["S"], list):
					for i in range(len(self.__database["S"]) - 1, -1, -1):
						if not (isinstance(self.__database["S"][i], str) and DatabaseManager.__Pattern.match(self.__database["S"][i])):
							del self.__database["S"][i]
							removedValueCount += 1
					self.__database["S"].sort()
					for i in range(len(self.__database["S"]) - 1, 0, -1):
						if self.__database["S"][i - 1] == self.__database["S"][i]:
							del self.__database["S"][i]
				else:
					self.__database["S"] = []
					initializedKeys.add("S")
				if "T" in self.__database and isinstance(self.__database["T"], dict):
					for key, value in tuple(self.__database["T"].items()):
						if not (isinstance(key, str) and DatabaseManager.__Pattern.match(key) and isinstance(value, bool)):
							del self.__database["T"][key]
							removedValueCount += 1
				else:
					self.__database["T"] = {}
					initializedKeys.add("T")
				if not ("U" in self.__database and isinstance(self.__database["U"], str)):
					self.__database["U"] = DatabaseManager.__Pattern.pattern
					initializedKeys.add("U")
				if not ("V" in self.__database and isinstance(self.__database["V"], str)):
					self.__database["V"] = self.__getVersionString()
					initializedKeys.add("V")
				return (True, (initializedKeys, removedKeyCounts, removedValueCount))
			else:
				self.__database = None
				return (False, ValueError("The data loaded from {0} could not be recognized. ".format(repr(self.__databaseFilePath))))
		except Exception as e:
			return (False, e)
	def check(self:object) -> tuple:
		if isinstance(self.__database, dict):
			orderedDict, d = OrderedDict(), OrderedDict()
			if "C" in self.__database and isinstance(self.__database["C"], dict):
				if "" in self.__database["C"] and isinstance(self.__database["C"][""], (tuple, list, set)):
					orderedDict["C"] = set(self.__database["C"][""])
				if "_" in self.__database["C"] and isinstance(self.__database["C"]["_"], dict):
					for key in self.__database["C"]["_"].keys():
						if isinstance(key, str) and isinstance(self.__database["C"]["_"][key], (tuple, list, set)):
							orderedDict["C" + key] = set(self.__database["C"]["_"][key])
			if "D" in self.__database and isinstance(self.__database["D"], (tuple, list, set)):
				orderedDict["D"] = set(self.__database["D"])
			if "M" in self.__database and isinstance(self.__database["M"], (tuple, list, set)):
				orderedDict["M"] = set(self.__database["M"])
			if "S" in self.__database and isinstance(self.__database["S"], (tuple, list, set)):
				orderedDict["S"] = set(self.__database["S"])
			keys = tuple(orderedDict.keys())
			keyLength = len(keys)
			for i in range(keyLength - 1):
				for j in range(i + 1, keyLength):
					intersection = orderedDict[keys[i]] & orderedDict[keys[j]]
					if intersection:
						d[("${0}$".format(keys[i]), "${0}$".format(keys[j]))] = intersection
			return (not d, d)
		else:
			return (False, TypeError("The database is not a ``dict``. Please check whether the method function ``load`` has been called. "))
	def __fetchPackageNamesFromURL(self:object, URL:str, exceptionMappings:dict) -> set:
		packageNames = set()
		if isinstance(URL, str) and isinstance(exceptionMappings, dict):
			if URL not in DatabaseManager.__Caches:
				try:
					if DatabaseManager.__get is None:
						DatabaseManager.__get = __import__("requests").get
					r = DatabaseManager.__get(URL, timeout = self.__connectionTimeout)
					if 200 == r.status_code:
						DatabaseManager.__Caches[URL] = r.content
					else:
						exceptionMappings[URL] = r.status_code
				except Exception as e:
					exceptionMappings[URL] = e
			if URL in DatabaseManager.__Caches:
				try:
					obj = loads(DatabaseManager.__Caches[URL])
					if isinstance(obj, (tuple, list)):
						for item in obj:
							if isinstance(item, dict) and "name" in item and DatabaseManager.__Pattern.match(item["name"]):
								packageNames.add(item["name"])
					elif isinstance(obj, dict):
						if "modules" in obj and isinstance(obj["modules"], (tuple, list)):
							for item in obj["modules"]:
								if isinstance(item, dict) and "name" in item and DatabaseManager.__Pattern.match(item["name"]):
									packageNames.add(item["name"])
						elif "$D$" in obj and isinstance(obj["$D$"], list):
							for item in obj["$D$"]:
								if (
									isinstance(item, dict) and "packageName" in item and "category" in item and len(item["category"]) <= 5
									and item["category"].startswith("$D") and item["category"].endswith("$")
								):
									if isinstance(item["packageName"], (tuple, list, set)):
										for packageName in item["packageName"]:
											if DatabaseManager.__Pattern.match(packageName):
												packageNames.add(packageName)
									elif isinstance(item["packageName"], str) and DatabaseManager.__Pattern.match(item["packageName"]):
										packageNames.add(item["packageName"])
					else:
						try:
							for packageName in DatabaseManager.__SpanPattern.findall(DatabaseManager.__Caches[URL].decode("utf-8")):
								packageNames.add(packageName)
						except Exception as e:
							exceptionMappings[URL] = e
				except Exception:
					try:
						for packageName in DatabaseManager.__SpanPattern.findall(DatabaseManager.__Caches[URL].decode("utf-8")):
							packageNames.add(packageName)
					except Exception as e:
						exceptionMappings[URL] = e
		return packageNames
	def updateFromURLs(self:object, URLs:tuple|list|set|str, key:str, incrementalUpdate:bool = True) -> tuple:
		try:
			if isinstance(self.__database, dict) and key in ("D", "M"):
				stack, packageNames, exceptionMappings, originalSize = [URLs], set(), OrderedDict(), 0
				while stack:
					element = stack.pop()
					if isinstance(element, (tuple, list, set)):
						stack.extend(reversed(element))
					elif isinstance(element, str):
						urlComponents = urlsplit(element)
						if urlComponents.path.count(DatabaseManager.__PaginationPlaceholder) + urlComponents.query.count(DatabaseManager.__PaginationPlaceholder) == 1:
							firstPageURL = element.replace(DatabaseManager.__PaginationPlaceholder, "1")
							if firstPageURL not in DatabaseManager.__Caches:
								if DatabaseManager.__get is None:
									DatabaseManager.__get = __import__("requests").get # stop getting all the remaining URLs by raising
								try:
									r = DatabaseManager.__get(firstPageURL, timeout = self.__connectionTimeout)
									if 200 == r.status_code:
										DatabaseManager.__Caches[firstPageURL] = r.content
								except Exception:
									pass
							if firstPageURL in DatabaseManager.__Caches:
								try:
									firstPageObject = loads(DatabaseManager.__Caches[firstPageURL])
									for possibleKey in firstPageObject.keys(): # raise if it is not a ``dict`` object
										if isinstance(possibleKey, str) and possibleKey.strip().lower().rstrip("s") in (
											"page count", "page_count", "pagecount", "total page", "total_page", "totalpage"
										):
											stack.extend(element.replace(
												DatabaseManager.__PaginationPlaceholder, str(page)
											) for page in range(int(firstPageObject[possibleKey]), 0, -1))
											break
									else:
										exceptionMappings[element] = KeyError("Failed to find a suitable key that indicates the total page count. ")
								except Exception as e:
									exceptionMappings[element] = e
							else:
								packageNames.update(self.__fetchPackageNamesFromURL(element, exceptionMappings)) # treat the placeholder as part of the URL
						else:
							packageNames.update(self.__fetchPackageNamesFromURL(element, exceptionMappings))
				if key in self.__database and isinstance(self.__database[key], (tuple, list, set)) and incrementalUpdate is not False:
					originalSize = len(self.__database[key])
					packageNames.update(self.__database[key])
				self.__database[key] = sorted(list(packageNames))
				return (True, len(self.__database[key]) - originalSize, exceptionMappings)
			else:
				return (False, 0, KeyError("The database was not initialized or the condition ``key in (\"D\", \"M\")`` was not satisfied. "))
		except Exception as e:
			return (False, 0, e)
	def summarize(self:object, key:str) -> int|None:
		if isinstance(self.__database, dict) and isinstance(key, str):
			if key in self.__database and isinstance(self.__database[key], (tuple, list)):
				return len(self.__database[key])
		else:
			return None
	def save(self:object) -> tuple:
		if isinstance(self.__database, dict):
			self.__database["V"] = self.__getVersionString()
			try:
				with open(self.__databaseFilePath, "w", encoding = self.__encoding) as f:
					dump(self.__database, f, indent = "\t", ensure_ascii = False, sort_keys = True)
				return (True, None)
			except Exception as e:
				return (False, e)
		else:
			return (False, TypeError("The database is not a ``dict``. Please check whether the method function ``load`` has been called. "))
	@staticmethod
	def getDefaultConnectionTimeout() -> int|float:
		return DatabaseManager.__DefaultConnectionTimeout

class SubprocessRunner:
	__DefaultExecutionTimeout = 20
	__PopenKwargs = None
	__WindowsJobHelper = None
	__ProcessTreeTermination = None
	def __init__(self:object, executionTimeout:int|float = __DefaultExecutionTimeout) -> object:
		if isinstance(executionTimeout, (int, float)) and 0 < executionTimeout <= 10866849595521999306752:
			self.__executionTimeout = executionTimeout
		else:
			self.__executionTimeout = SubprocessRunner.__DefaultExecutionTimeout
	@staticmethod
	def __initializePopenKwargs() -> None:
		try: # Windows: launch child processes in a new hidden console window isolated from the parent console
			from subprocess import CREATE_NEW_CONSOLE, CREATE_NEW_PROCESS_GROUP, STARTF_USESHOWWINDOW, STARTUPINFO, SW_HIDE
			startupInfo = STARTUPINFO()
			startupInfo.dwFlags |= STARTF_USESHOWWINDOW
			startupInfo.wShowWindow = SW_HIDE
			SubprocessRunner.__PopenKwargs = {
				"creationflags": CREATE_NEW_CONSOLE | CREATE_NEW_PROCESS_GROUP,
				"startupinfo": startupInfo
			}
		except ImportError:
			SubprocessRunner.__PopenKwargs = {"start_new_session": True}
	@staticmethod
	def __initializeWindowsJobHelper() -> None:
		try:
			from ctypes import Structure, WinDLL, byref, c_int, c_int64, c_size_t, c_uint32, c_uint64, c_void_p, sizeof
			class _JOBOBJECT_BASIC_LIMIT_INFORMATION(Structure):
				_fields_ = [
					("PerProcessUserTimeLimit", c_int64),
					("PerJobUserTimeLimit", c_int64),
					("LimitFlags", c_uint32),
					("MinimumWorkingSetSize", c_size_t),
					("MaximumWorkingSetSize", c_size_t),
					("ActiveProcessLimit", c_uint32),
					("Affinity", c_size_t),
					("PriorityClass", c_uint32),
					("SchedulingClass", c_uint32)
				]
			class _IO_COUNTERS(Structure):
				_fields_ = [
					("ReadOperationCount", c_uint64),
					("WriteOperationCount", c_uint64),
					("OtherOperationCount", c_uint64),
					("ReadTransferCount", c_uint64),
					("WriteTransferCount", c_uint64),
					("OtherTransferCount", c_uint64)
				]
			class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(Structure):
				_fields_ = [
					("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
					("IoInfo", _IO_COUNTERS),
					("ProcessMemoryLimit", c_size_t),
					("JobMemoryLimit", c_size_t),
					("PeakProcessMemoryUsed", c_size_t),
					("PeakJobMemoryUsed", c_size_t)
				]
			kernel32 = WinDLL("kernel32", use_last_error = True)
			kernel32.CreateJobObjectW.argtypes = [c_void_p, c_void_p]
			kernel32.CreateJobObjectW.restype = c_void_p
			kernel32.SetInformationJobObject.argtypes = [c_void_p, c_int, c_void_p, c_uint32]
			kernel32.SetInformationJobObject.restype = c_int
			kernel32.AssignProcessToJobObject.argtypes = [c_void_p, c_void_p]
			kernel32.AssignProcessToJobObject.restype = c_int
			kernel32.TerminateJobObject.argtypes = [c_void_p, c_uint32]
			kernel32.TerminateJobObject.restype = c_int
			kernel32.CloseHandle.argtypes = [c_void_p]
			kernel32.CloseHandle.restype = c_int
			def createJob() -> object:
				jobHandle = kernel32.CreateJobObjectW(None, None)
				if not jobHandle:
					return None
				info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
				info.BasicLimitInformation.LimitFlags = 0x00002000 # JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
				if not kernel32.SetInformationJobObject(jobHandle, 9, byref(info), sizeof(info)):
					kernel32.CloseHandle(jobHandle)
					return None
				return jobHandle
			def assignJob(jobHandle:object, processHandle:int) -> bool:
				return bool(jobHandle and kernel32.AssignProcessToJobObject(jobHandle, processHandle))
			def terminateJob(jobHandle:object) -> bool:
				if not jobHandle:
					return False
				result = bool(kernel32.TerminateJobObject(jobHandle, 1))
				kernel32.CloseHandle(jobHandle)
				return result
			def closeJob(jobHandle:object) -> None:
				if jobHandle:
					kernel32.CloseHandle(jobHandle)
			SubprocessRunner.__WindowsJobHelper = (createJob, assignJob, terminateJob, closeJob)
		except Exception:
			SubprocessRunner.__WindowsJobHelper = False
	@staticmethod
	def __initializeProcessTreeTermination() -> None:
		try:
			from os import getpgid, killpg
			from signal import SIGKILL
			def terminate(PID:int, jobHandle:object = None, jobAssigned:bool = False) -> None:
				try:
					killpg(getpgid(PID), SIGKILL)
				except ProcessLookupError:
					try:
						killpg(PID, SIGKILL)
					except ProcessLookupError:
						pass
			SubprocessRunner.__ProcessTreeTermination = staticmethod(terminate)
		except ImportError: # Windows
			from subprocess import CREATE_NO_WINDOW, DEVNULL, call
			if SubprocessRunner.__WindowsJobHelper is None:
				SubprocessRunner.__initializeWindowsJobHelper()
			def terminate(PID:int, jobHandle:object = None, jobAssigned:bool = False) -> None:
				terminatedByJob = False
				if jobHandle and SubprocessRunner.__WindowsJobHelper:
					terminatedByJob = SubprocessRunner.__WindowsJobHelper[2](jobHandle) and jobAssigned
				if not terminatedByJob:
					try:
						call(("taskkill", "/F", "/T", "/PID", str(PID)), stdout = DEVNULL, stderr = DEVNULL, creationflags = CREATE_NO_WINDOW)
					except OSError:
						pass
			SubprocessRunner.__ProcessTreeTermination = staticmethod(terminate)
	def run(self:object, command:tuple|list, timeout:int|float|None = None, echoOutput:bool = False) -> CompletedProcess:
		if SubprocessRunner.__PopenKwargs is None:
			SubprocessRunner.__initializePopenKwargs()
		if SubprocessRunner.__ProcessTreeTermination is None:
			SubprocessRunner.__initializeProcessTreeTermination()
		effectiveTimeout = self.__executionTimeout if timeout is None else timeout
		jobHandle = SubprocessRunner.__WindowsJobHelper[0]() if SubprocessRunner.__WindowsJobHelper else None
		jobAssigned = False
		try:
			with Popen(command, stdout = PIPE, stderr = PIPE, text = True, errors = "replace", **SubprocessRunner.__PopenKwargs) as process:
				if jobHandle and SubprocessRunner.__WindowsJobHelper:
					jobAssigned = SubprocessRunner.__WindowsJobHelper[1](jobHandle, int(process._handle))
				try:
					stdout, stderr = process.communicate(timeout = effectiveTimeout)
				except TimeoutExpired as e:
					SubprocessRunner.__ProcessTreeTermination(process.pid, jobHandle, jobAssigned)
					jobHandle = None
					try:
						stdout, stderr = process.communicate(timeout = 5)
					except Exception:
						stdout, stderr = e.output, e.stderr
					raise TimeoutExpired(command, effectiveTimeout, output = stdout, stderr = stderr)
				except BaseException:
					SubprocessRunner.__ProcessTreeTermination(process.pid, jobHandle, jobAssigned)
					jobHandle = None
					raise
				if echoOutput:
					if stdout:
						print(stdout, end = "")
					if stderr:
						print(stderr, end = "", file = sysStderr)
				return CompletedProcess(command, process.returncode, stdout, stderr)
		finally:
			if jobHandle and SubprocessRunner.__WindowsJobHelper:
				SubprocessRunner.__WindowsJobHelper[3](jobHandle)
	@staticmethod
	def getDefaultExecutionTimeout() -> int|float:
		return SubprocessRunner.__DefaultExecutionTimeout

class Status(IntEnum):
	EXIT_SUCCESS = 0
	EXIT_FAILURE = 1
	EXIT_USAGE = 64
	EXIT_SOFTWARE = 70
	EXIT_INTERRUPTED = 130

class Parser:
	__OptionCompile = ("c", "/c", "-c", "compile", "/compile", "--compile")
	__OptionHelp = ("h", "/h", "-h", "help", "/help", "--help")
	__OptionPush = ("p", "/p", "-p", "push", "/push", "--push")
	__OptionTime = ("t", "/t", "-t", "time", "/time", "--time")
	__DefaultTime = float("inf")
	__tcgetattr = None
	__OriginalConsoleAttributes = None
	__ECHOLESSNESS = None
	__EcholessConsoleAttributes = None
	__tcsetattr = None
	__WindowsConsoleHelper = None
	__OriginalWindowsConsoleMode = None
	@staticmethod
	def __formatOption(option:tuple|list, pre:str = "[", sep:str = "|", suf:str = "]") -> str:
		if isinstance(option, (tuple, list)) and all(isinstance(op, str) for op in option):
			prefix = pre if isinstance(pre, str) else "["
			separator = sep if isinstance(sep, str) else "|"
			suffix = suf if isinstance(suf, str) else "]"
			return prefix + separator.join(option) + suffix
		else:
			return ""
	@staticmethod
	def __printHelp() -> None:
		print("This is the regular updater for synchronizing the database, compiling the generator, and updating the SHA-512 checksums of the Bypasser rooting-layer system module. ")
		print()
		print("Options (case-insensitive): ")
		print("\t{0}\t\tForce recompiling the C++ generator binaries even if all binaries already exist. ".format(Parser.__formatOption(Parser.__OptionCompile)))
		print("\t{0}\t\tPrint this help document. ".format(Parser.__formatOption(Parser.__OptionHelp)))
		print("\t{0}\t\tCommit and push the updated files to GitHub via ``git`` on Unix-like platforms. ".format(Parser.__formatOption(Parser.__OptionPush)))
		print(
			"\t{0} [0|0.1|1|10|...|inf]\t\tSpecify the waiting time before exiting, which should be non-negative. ".format(Parser.__formatOption(Parser.__OptionTime))
			+ "Passing inf requires users to manually press the Enter key before exiting. The default value is {0}. ".format(Parser.__DefaultTime)
		)
		print()
	@staticmethod
	def __parseRealNumber(string:str) -> int|float|None:
		try:
			realNumberString = "".join(character for character in string if character in "+-." or '0' <= character <= '9' or 'A' <= character <= 'Z' or 'a' <= character <= 'z').lower()
			if "x" not in realNumberString and "e" in realNumberString and not realNumberString.endswith("e"):
				return float(realNumberString)
			else:
				minusSign = False
				while realNumberString:
					if '+' == realNumberString[0]:
						realNumberString = realNumberString[1:]
					elif '-' == realNumberString[0]:
						minusSign, realNumberString = not minusSign, realNumberString[1:]
					else:
						break
				realNumberString = realNumberString.lstrip("0")
				if realNumberString.startswith("b"):
					base, digits, realNumberString = 2, "01", realNumberString[1:]
				elif realNumberString.startswith("q"):
					base, digits, realNumberString = 4, "0123", realNumberString[1:]
				elif realNumberString.startswith("o"):
					base, digits, realNumberString = 8, "01234567", realNumberString[1:]
				elif realNumberString.startswith(("d", "l")):
					base, digits, realNumberString = 10, "0123456789", realNumberString[1:]
				elif realNumberString.startswith(("h", "x")):
					base, digits, realNumberString = 16, "0123456789abcdef", realNumberString[1:]
				elif realNumberString.endswith("b"):
					base, digits, realNumberString = 2, "01", realNumberString[:-1]
				elif realNumberString.endswith("q"):
					base, digits, realNumberString = 4, "0123", realNumberString[:-1]
				elif realNumberString.endswith("o"):
					base, digits, realNumberString = 8, "01234567", realNumberString[:-1]
				elif realNumberString.endswith(("d", "l")):
					base, digits, realNumberString = 10, "0123456789", realNumberString[:-1]
				elif realNumberString.endswith(("h", "x")):
					base, digits, realNumberString = 16, "0123456789abcdef", realNumberString[:-1]
				else:
					base, digits = 10, "0123456789"
				if "inf" == realNumberString:
					realNumber = float("inf")
				elif "nan" == realNumberString:
					realNumber = float("nan")
				else:
					integerPartString, decimalPartString = realNumberString.split(".")[:2] if "." in realNumberString else (realNumberString, "")
					realNumber = 0
					for character in reversed(decimalPartString.rstrip("0")):
						realNumber += digits.index(character)
						realNumber /= base
					integerPartString = integerPartString.lstrip("0")
					if integerPartString:
						realNumber += int(integerPartString, base = base)
					if isinstance(realNumber, float) and realNumber.is_integer():
						realNumber = int(realNumber)
				if minusSign:
					realNumber = -realNumber
				return realNumber
		except:
			return None
	@staticmethod
	def parse(args:tuple|list) -> tuple:
		arguments = tuple(argument for argument in args if isinstance(argument, str)) if isinstance(args, (tuple, list)) else ()
		flag, forceCompilation, pushConfirmed, waitingTime = (None, False, False, Parser.__DefaultTime)
		index, argumentCount, buffers = 1, len(arguments), []
		while index < argumentCount:
			argument = arguments[index].lower()
			if argument in Parser.__OptionCompile:
				forceCompilation = True
			elif argument in Parser.__OptionHelp:
				Parser.__printHelp()
				flag = Status.EXIT_SUCCESS
				break
			elif argument in Parser.__OptionPush:
				pushConfirmed = True
			elif argument in Parser.__OptionTime:
				index += 1
				if index < argumentCount:
					t = Parser.__parseRealNumber(arguments[index])
					if t is None:
						flag = Status.EXIT_USAGE
						buffers.append("Parser: The type of the value [{0}] = {1} for the waiting time option is invalid. ".format(index, repr(arguments[index])))
					elif t >= 0:
						waitingTime = t
					else:
						flag = Status.EXIT_USAGE
						buffers.append("Parser: The value [{0}] = {1} for the waiting time option should be a non-negative value. ".format(index, t))
					del t
				else:
					flag = Status.EXIT_USAGE
					buffers.append("Parser: The value for the waiting time option is missing at [{0}]. ".format(index))
			else:
				flag = Status.EXIT_USAGE
				buffers.append("Parser: The option [{0}] = {1} is unknown. ".format(index, repr(arguments[index])))
			index += 1
		if Status.EXIT_USAGE == flag:
			for buffer in buffers:
				print(buffer)
		return (flag, forceCompilation, pushConfirmed, waitingTime)
	@staticmethod
	def disableConsoleEchoes() -> bool:
		if "posix" == name:
			try:
				if Parser.__tcgetattr is None:
					Parser.__tcgetattr = import_module("termios").tcgetattr
				if Parser.__OriginalConsoleAttributes is None:
					Parser.__OriginalConsoleAttributes = Parser.__tcgetattr(0)
				if Parser.__ECHOLESSNESS is None:
					Parser.__ECHOLESSNESS = ~import_module("termios").ECHO
				if Parser.__EcholessConsoleAttributes is None:
					Parser.__EcholessConsoleAttributes = Parser.__tcgetattr(0)
					Parser.__EcholessConsoleAttributes[3] &= Parser.__ECHOLESSNESS
				if Parser.__tcsetattr is None:
					Parser.__tcsetattr = import_module("termios").tcsetattr
				Parser.__tcsetattr(0, 0, Parser.__EcholessConsoleAttributes)
			except:
				return False
		elif "nt" == name:
			try:
				if Parser.__WindowsConsoleHelper is None:
					ctypesModule = import_module("ctypes")
					kernel32 = ctypesModule.WinDLL("kernel32", use_last_error = True)
					kernel32.GetStdHandle.argtypes = [ctypesModule.c_int]
					kernel32.GetStdHandle.restype = ctypesModule.c_void_p
					kernel32.GetConsoleMode.argtypes = [ctypesModule.c_void_p, ctypesModule.POINTER(ctypesModule.c_uint32)]
					kernel32.GetConsoleMode.restype = ctypesModule.c_int
					kernel32.SetConsoleMode.argtypes = [ctypesModule.c_void_p, ctypesModule.c_uint32]
					kernel32.SetConsoleMode.restype = ctypesModule.c_int
					Parser.__WindowsConsoleHelper = (kernel32, ctypesModule.c_uint32, ctypesModule.byref)
				kernel32, c_uint32, byref = Parser.__WindowsConsoleHelper
				stdinHandle = kernel32.GetStdHandle(-10) # STD_INPUT_HANDLE
				mode = c_uint32()
				if not stdinHandle or not kernel32.GetConsoleMode(stdinHandle, byref(mode)):
					return False
				if Parser.__OriginalWindowsConsoleMode is None:
					Parser.__OriginalWindowsConsoleMode = mode.value
				if not kernel32.SetConsoleMode(stdinHandle, mode.value & ~0x0004): # ~ENABLE_ECHO_INPUT
					return False
			except:
				return False
		return True
	@staticmethod
	def restoreConsoleEchoes() -> bool:
		if "posix" == name:
			if Parser.__OriginalConsoleAttributes is not None:
				try:
					Parser.__tcsetattr(0, 0, Parser.__OriginalConsoleAttributes)
					Parser.__OriginalConsoleAttributes = None
				except:
					return False
		elif "nt" == name:
			if Parser.__OriginalWindowsConsoleMode is not None and Parser.__WindowsConsoleHelper is not None:
				try:
					kernel32 = Parser.__WindowsConsoleHelper[0]
					stdinHandle = kernel32.GetStdHandle(-10)
					if stdinHandle:
						kernel32.SetConsoleMode(stdinHandle, Parser.__OriginalWindowsConsoleMode)
					Parser.__OriginalWindowsConsoleMode = None
				except:
					return False
		return True

class RegularUpdater:
	__RepositoryDirectoryPermission = 0o755
	__RepositoryWritableFilePermission = 0o644
	__RepositoryReadonlyFilePermission = 0o444
	__RepositoryExecutableFilePermission = 0o744
	__CurrentABBytes = b"CurrentAB="
	def __init__(
		self:object, srcDirectoryPath:str, webrootName:str, databaseFileName:str, cppBinaryDirectoryName:str, actionAFileName:str, actionBFileName:str, 
		connectionTimeout:int|float = DatabaseManager.getDefaultConnectionTimeout(), executionTimeout:int|float = SubprocessRunner.getDefaultExecutionTimeout()
	) -> object: # 0b00000000 -> 0b00000001
		try:
			# Parameters #
			self.__srcDirectoryPath = srcDirectoryPath
			self.__webrootName = webrootName
			self.__databaseFileName = databaseFileName
			self.__cppBinaryDirectoryName = cppBinaryDirectoryName
			self.__actionAFileName = actionAFileName
			self.__actionBFileName = actionBFileName
			self.__connectionTimeout = connectionTimeout if isinstance(connectionTimeout, (int, float)) and 0 < connectionTimeout <= 2147483 else DatabaseManager.getDefaultConnectionTimeout()
			if isinstance(executionTimeout, (int, float)) and 0 < executionTimeout <= 10866849595521999306752:
				self.__executionTimeout = executionTimeout
			else:
				self.__executionTimeout = SubprocessRunner.getDefaultExecutionTimeout()
			
			# Initialization #
			self.__webrootDirectoryPath = join(self.__srcDirectoryPath, self.__webrootName)
			self.__databaseFilePath = join(self.__webrootDirectoryPath, self.__databaseFileName)
			self.__cppBinaryDirectoryPath = join(self.__srcDirectoryPath, self.__cppBinaryDirectoryName)
			self.__webrootFilePath = join(self.__srcDirectoryPath, self.__webrootName + ".zip")
			self.__actionAFilePath = join(self.__srcDirectoryPath, self.__actionAFileName)
			self.__actionBFilePath = join(self.__srcDirectoryPath, self.__actionBFileName)
			
			# Main #
			self.__databaseManager = DatabaseManager(databaseFilePath = self.__databaseFilePath, connectionTimeout = self.__connectionTimeout)
			self.__subprocessRunner = SubprocessRunner(executionTimeout = self.__executionTimeout)
			self.__flag = 0b00000001
			print("Successfully initialized the updater with the parameters passed. ")
		except Exception as e:
			self.__flag = 0b00000000
			print("Failed to initialize the updater with the parameters passed. ")
	def gitPull(self:object) -> bool: # 0b00000001 + 0b00000001 -> 0b00000010
		if self.__flag & 0b00000011 >= 1:
			self.__flag = self.__flag & 0b00000000 | 0b00000001
			print("Pulling from the remote repository. ")
			try:
				result = self.__subprocessRunner.run(("git", "pull"), echoOutput = True)
				if Status.EXIT_SUCCESS == result.returncode:
					self.__flag += 0b00000001
					print("Successfully pulled from the remote repository. ")
					return True
				else:
					print("Failed to pull from the remote repository. ")
					return False
			except TimeoutExpired as e:
				print("Failed to pull from the remote repository due to {0}. ".format({"cmd": e.cmd, "timeout": e.timeout}))
			except Exception as e:
				print("Failed to pull from the remote repository due to {0}. ".format(repr(e)))
		else:
			print("Please initialize the updater before pulling. ")
		return False
	def setPermissions(self:object) -> bool: # (0b00000010 | 0b00000011 -> 0b00000011, 0b01111111 + 0b01000000 -> 0b10111111)
		if (
			self.__flag & 0b00100000 and self.__flag & 0b00010000 and self.__flag & 0b00001000 and self.__flag & 0b00000100
			and self.__flag & 0b00000010 and self.__flag & 0b00000001 and self.__flag >> 6 >= 1
		):
			self.__flag = self.__flag & 0b00111111 | 0b01000000
		elif self.__flag & 0b00000011 >= 2:
			self.__flag = self.__flag & 0b00000000 | 0b00000010
		else:
			print("Please pull from the remote repository before setting permissions. ")
			return False
		exceptions = []
		try:
			chmod(".", RegularUpdater.__RepositoryDirectoryPermission)
			for root, directoryNames, fileNames in walk("."):
				for directoryName in directoryNames:
					directoryPath = join(root, directoryName)
					try:
						chmod(directoryPath, RegularUpdater.__RepositoryDirectoryPermission)
					except Exception as innerException:
						exceptions.append((directoryPath, RegularUpdater.__RepositoryDirectoryPermission, innerException))
				for fileName in fileNames:
					filePath = join(root, fileName)
					if "LICENSE" == fileName or splitext(fileName)[1] == ".sha512":
						try:
							chmod(filePath, RegularUpdater.__RepositoryReadonlyFilePermission)
						except Exception as innerException:
							exceptions.append((filePath, RegularUpdater.__RepositoryReadonlyFilePermission, innerException))
					elif "build.sh" == fileName:
						try:
							chmod(filePath, RegularUpdater.__RepositoryExecutableFilePermission)
						except Exception as innerException:
							exceptions.append((filePath, RegularUpdater.__RepositoryExecutableFilePermission, innerException))
					else:
						try:
							chmod(filePath, RegularUpdater.__RepositoryWritableFilePermission)
						except Exception as innerException:
							exceptions.append((filePath, RegularUpdater.__RepositoryWritableFilePermission, innerException))
		except Exception as outerException:
			exceptions.append((".", RegularUpdater.__RepositoryDirectoryPermission, outerException))
		if exceptions:
			print("Failed to set permissions due to the following exception(s). ")
			for index, (filePath, permission, exception) in enumerate(exceptions, start = 1):
				print("[{0}] {1} -> {2} -> {3}".format(index, repr(filePath), oct(permission), repr(exception)))
			return False
		else:
			if (
				self.__flag & 0b00100000 and self.__flag & 0b00010000 and self.__flag & 0b00001000 and self.__flag & 0b00000100
				and self.__flag & 0b00000010 and self.__flag & 0b00000001 and self.__flag >> 6 >= 1
			):
				self.__flag += 0b01000000
			elif self.__flag & 0b00000011 >= 2:
				self.__flag |= 0b00000011
			print("Successfully set permissions. ")
			return True
	def loadDatabase(self:object) -> bool: # 0b00?00011 + 0b00000100 -> 0b00?00111
		if self.__flag & 0b00000010 and self.__flag & 0b00000001:
			self.__flag &= 0b00100011
			validity, information = self.__databaseManager.load()
			if validity:
				if any(information[0]) or information[1] or information[2]:
					keys, values = tuple(zip(*sorted(information[1].items()))) if information[1] else ((), ())
					print("Loaded {0} with {1} key(s) initialized, {2} key(s) removed for Layer(s) {3}, and {4} value(s) removed in total. ".format(
						repr(self.__databaseFilePath), information[0], values, keys, information[2])
					)
				else:
					self.__flag += 0b00000100
					print("Successfully loaded the database from {0}. ".format(repr(self.__databaseFilePath)))
					return True
			else:
				print("Failed to load {0} due to {1}. ".format(repr(self.__databaseFilePath), repr(information)))
		else:
			print("Please initialize the updater and set permissions before loading the database. ")
		return False
	def checkDatabase(self:object) -> bool: # (0b00?00111, 0b00?01111) + 0b00000100 -> (0b00?01011, 0b00?10011)
		if self.__flag & 0b00000010 and self.__flag & 0b00000001:
			localFlag = self.__flag >> 2 & 0b111
			if localFlag >= 3:
				self.__flag = self.__flag & 0b00100011 | 0b00001100
			elif localFlag >= 1:
				self.__flag = self.__flag & 0b00100011 | 0b00000100
			else:
				print("Please load the database before checking. ")
				return False
		else:
			print("Please initialize the updater and load the database before checking the database. ")
			return False
		validity, d = self.__databaseManager.check()
		if validity:
			if d:
				print("Failed to pass the database check according to the equation system. ")
				for key, value in d.items():
					print("\t{0} -> {1}".format(key, value))
			else:
				self.__flag += 0b00000100
				print("Successfully passed the database check according to the equation system. ")
				return True
		else:
			print("Failed to check the database according to the equation system due to {0}. ".format(repr(d)))
		return False
	def synchronizeDatabase(self:object, targetURLs:OrderedDict|dict) -> bool: # 0b00?01011 + 0b00000100 -> 0b00?01111
		if self.__flag & 0b00000010 and self.__flag & 0b00000001 and self.__flag >> 2 & 0b111 >= 2 and isinstance(targetURLs, (OrderedDict, dict)):
			self.__flag, localFlag = self.__flag & 0b00100011 | 0b00001000, bool(targetURLs)
			for key, value in targetURLs.items():
				if key in ('D', 'M'):
					validity, delta, exceptionMappings = self.__databaseManager.updateFromURLs(value, key)
					if validity:
						if exceptionMappings:
							localFlag = False
							print("Updated {0} package name(s) of ${1}$ from {2} with the following exception(s). ".format(delta, key, value))
							for index, (exceptionKey, exceptionValue) in enumerate(exceptionMappings.items(), start = 1):
								print("[{0}] {1} -> {2}".format(index, repr(exceptionKey), repr(exceptionValue) if isinstance(exceptionValue, Exception) else exceptionValue))
						else:
							print("Successfully updated {0} package name(s) of ${1}$ from {2}. ".format(delta, key, value))
					else:
						localFlag = False
						print("Failed to update package names of ${0}$ from {1} due to {2}. ".format(key, value, repr(exceptionMappings)))
				else:
					print("The key passed was neither \'D\' nor \'M\'. ")
			print("Current $\\|D\\|$ is {0}, and $\\|M\\|$ is {1}. ".format(self.__databaseManager.summarize('D'), self.__databaseManager.summarize('M')))
			if localFlag:
				self.__flag += 0b00000100
				return True
		else:
			print("Please check the database and the parameter types before synchronizing. ")
		return False
	def saveDatabase(self:object) -> bool: # 0b00?10011 + 0b00000100 -> 0b00?10111
		if self.__flag & 0b00000010 and self.__flag & 0b00000001 and self.__flag >> 2 & 0b111 >= 4:
			self.__flag = self.__flag & 0b00100011 | 0b00010000
			validity, exception = self.__databaseManager.save()
			if validity:
				self.__flag += 0b00000100
				print("Successfully wrote the database to the database file {0}. ".format(repr(self.__databaseFilePath)))
				return True
			else:
				print("Failed to write the database to the database file {0} due to {1}. ".format(repr(self.__databaseFilePath), repr(exception)))
		else:
			print("Please check the database again before saving. ")
		return False
	def compileCPP(self:object, cppSourceDirectoryPath:str, cppSourceMainFileName:str, forceCompilation:bool = False) -> bool: # 0b00?10111 + 0b00000100 -> 0b00?11011
		if self.__flag & 0b00000010 and self.__flag & 0b00000001 and self.__flag >> 2 & 0b111 >= 5:
			self.__flag = self.__flag & 0b00100011 | 0b00010100
			localFlag = True
			tripleABI = (
				["aarch64-linux-android21", "arm64-v8a", None], ["armv7a-linux-androideabi21", "armeabi-v7a", None], 
				["x86_64-linux-android21", "x86_64", None], ["i686-linux-android21", "x86", None]
			)
			for entryABI in tripleABI:
				keyABI, valueABI, _ = entryABI
				try:
					cppBinaryFilePath = join(self.__cppBinaryDirectoryPath, "{0}_{1}".format(cppSourceMainFileName, valueABI))
					entryABI[2] = cppBinaryFilePath
					if not isfile(cppBinaryFilePath):
						localFlag = False
				except Exception:
					localFlag = False
			if localFlag and forceCompilation is not True:
				choice = False
				print("Skipped compiling CPP sources since all executable binaries already exist. ")
			else:
				choice = True
			if choice:
				try:
					makedirs(self.__cppBinaryDirectoryPath, exist_ok = True)
					localFlag = True
					print("Successfully prepared the directory {0}. ".format(repr(self.__cppBinaryDirectoryPath)))
				except Exception as e:
					localFlag = False
					print("Failed to prepare the directory {0} due to {1}. ".format(repr(self.__cppBinaryDirectoryPath), repr(e)))
				if localFlag:
					cppSourceFilePath = join(cppSourceDirectoryPath, cppSourceMainFileName + ".cpp")
					for keyABI, valueABI, cppBinaryFilePath in tripleABI:
						try:
							result = self.__subprocessRunner.run((
								"{0}-clang++".format(keyABI), "-O3", "-Wall", "-Wextra", "-Wpedantic", "-I", cppSourceDirectoryPath, 
								cppSourceFilePath, "-o", cppBinaryFilePath, "-static-libstdc++", "-fPIE", "-pie"
							))
							if result.returncode != Status.EXIT_SUCCESS:
								localFlag = False
								print("Failed to compile {0} to {1} due to errors {2}. ".format(repr(cppSourceFilePath), repr(cppBinaryFilePath), repr(result)))
							elif result.stdout or result.stderr:
								localFlag = False
								print("Compiled {0} to {1} with warnings {2}. ".format(repr(cppSourceFilePath), repr(cppBinaryFilePath), repr(result)))
							else:
								print("Successfully compiled {0} to {1} without errors or warnings. ".format(repr(cppSourceFilePath), repr(cppBinaryFilePath)))
						except TimeoutExpired as e:
							localFlag = False
							print("Failed to compile the CPP due to {0}. ".format({"cmd":e.cmd, "stderr":e.stderr, "stdout":e.stdout, "timeout":e.timeout}))
						except Exception as e:
							localFlag = False
							print("Failed to compile the CPP due to {0}. ".format(repr(e)))
				if localFlag:
					self.__flag += 0b00000100
					return True
			else:
				self.__flag += 0b00000100
				return True
		else:
			print("Please save the database before compiling the CPP. ")
		return False
	def compress(self:object, extensionsExcluded:tuple|list|set) -> bool: # 0b00?11011 | 0b00011100 -> 0b00?11111
		if self.__flag & 0b00000010 and self.__flag & 0b00000001 and self.__flag >> 2 & 0b111 >= 6 and isinstance(extensionsExcluded, (tuple, list, set)):
			self.__flag = self.__flag & 0b00100011 | 0b00011000
			if isdir(self.__webrootDirectoryPath):
				try:
					with ZipFile(self.__webrootFilePath, "w") as zipf:
						for root, _, fileNames in walk(self.__webrootDirectoryPath):
							for fileName in fileNames:
								if splitext(fileName)[1] not in extensionsExcluded:
									filePath = join(root, fileName)
									relativePath = relpath(filePath, self.__webrootDirectoryPath).replace(sep, "/")
									zipInfo = ZipInfo(relativePath)
									zipInfo.external_attr = RegularUpdater.__RepositoryWritableFilePermission << 16
									with open(filePath, "rb") as f:
										zipf.writestr(zipInfo, f.read())
					self.__flag |= 0b00011100
					print("Successfully compressed the web UI directory {0} to {1}. ".format(repr(self.__webrootDirectoryPath), repr(self.__webrootFilePath)))
					return True
				except Exception as e:
					print("Failed to compress the web UI directory {0} to {1} due to {2}. ".format(repr(self.__webrootDirectoryPath), repr(self.__webrootFilePath), repr(e)))
			else:
				print("The webroot directory path {0} does not exist or exists not as a directory. ".format(repr(self.__webrootDirectoryPath))) 
		else:
			print("Please compile the CPP before compressing the webroot directory. ")
		return False
	def checkShell(self:object) -> bool: # 0b000???11 | 0b00100000 -> 0b001???11
		if self.__flag & 0b00000010 and self.__flag & 0b00000001:
			self.__flag &= 0b00011111
			if "posix" == name:
				filePaths = []
				try:
					for root, _, fileNames in walk(self.__srcDirectoryPath):
						for fileName in fileNames:
							if splitext(fileName)[1] == ".sh":
								filePaths.append(join(root, fileName))
				except Exception as e:
					print("Failed to walk {0} due to {1}. ".format(repr(self.__srcDirectoryPath), repr(e)))
				filePaths.sort()
				totalCount = len(filePaths)
				if totalCount:
					length, successCount = len(str(totalCount)), 0
					for i, filePath in enumerate(filePaths, start = 1):
						try:
							result = self.__subprocessRunner.run(("sh", "-n", filePath))
							if Status.EXIT_SUCCESS == result.returncode:
								successCount += 1
								print("[{{0:0>{0}}}] {{1}} -> Passed (sh)".format(length).format(i, repr(filePath)))
							else:
								print("[{{0:0>{0}}}] {{1}} -> Failed (sh) -> {{2}}".format(length).format(i, repr(filePath), result))
						except TimeoutExpired as e:
							print("[{{0:0>{0}}}] {{1}} -> Failed (sh) -> {{2}}".format(length).format(i, repr(filePath), {
								"cmd":e.cmd, "stderr":e.stderr, "stdout":e.stdout, "timeout":e.timeout
							}))
						except Exception as e:
							print("[{{0:0>{0}}}] {{1}} -> Failed (sh) -> {{2}}".format(length).format(i, repr(filePath), repr(e)))
					try:
						with open(self.__actionAFilePath, "rb") as f:
							contentA = f.read()
						with open(self.__actionBFilePath, "rb") as f:
							contentB = f.read()
						if (
							contentA.count(b"\nreadonly " + RegularUpdater.__CurrentABBytes + b"\"A\"\n") == 1
							and contentB.count(b"\nreadonly " + RegularUpdater.__CurrentABBytes + b"\"B\"\n") == 1
							and contentA.replace(
								b"\nreadonly " + RegularUpdater.__CurrentABBytes + b"\"A\"\n", 
								b"\nreadonly " + RegularUpdater.__CurrentABBytes + b"\"B\"\n"
							) == contentB
						):
							print("Successfully verified the differences between {0} and {1}. ".format(repr(self.__actionAFilePath), repr(self.__actionBFilePath)))
							if successCount == totalCount:
								self.__flag |= 0b00100000
								return True					
						else:
							print("Failed to verify the differences between {0} and {1}. ".format(repr(self.__actionAFilePath), repr(self.__actionBFilePath)))
					except Exception as e:
						print("Failed to verify the differences between {0} and {1} due to {2}".format(repr(self.__actionAFilePath), repr(self.__actionBFilePath), repr(e)))
				else:
					print("The source directory path {0} does not contain any shell scripts. ".format(repr(self.__srcDirectoryPath)))
			else:
				print("Skipped checking shell scripts since this is not a Unix-like platform. ")
		else:
			print("Please initialize the updater before checking differences. ")
		return False
	def updateSHA512(self:object, encoding:str = "utf-8") -> bool: # 0b00111111 + 0b01000000 -> 0b01111111
		if self.__flag & 0b00100000 and self.__flag & 0b00010000 and self.__flag & 0b00001000 and self.__flag & 0b00000100 and self.__flag & 0b00000010 and self.__flag & 0b00000001:
			self.__flag &= 0b00111111
			filePaths = []
			try:
				for root, _, fileNames in walk(self.__srcDirectoryPath):
					for fileName in fileNames:
						filePath = join(root, fileName)
						if splitext(fileName)[1] == ".sha512":
							try:
								remove(filePath)
							except Exception:
								pass
						else:
							filePaths.append(filePath)
			except Exception as e:
				print("Failed to walk {0} due to {1}. ".format(repr(self.__srcDirectoryPath), repr(e)), end = "")
			filePaths.sort()
			totalCount = len(filePaths)
			if totalCount:
				length, successCount = len(str(totalCount)), 0
				print("Generating SHA-512 value files for {0} item(s). ".format(totalCount))
				for i, filePath in enumerate(filePaths, start = 1):
					try:
						if join(self.__srcDirectoryPath, self.__webrootName + ".zip") == filePath:
							digests = []
							for root, _, fileNames in walk(join(self.__srcDirectoryPath, self.__webrootName)):
								for fileName in fileNames:
									if splitext(fileName)[1].lower() not in (".prop", ".sha512"):
										fileP = join(root, fileName)
										with open(fileP, "rb") as f:
											digests.append(sha512(f.read()).hexdigest() + "  " + relpath(fileP, self.__srcDirectoryPath).replace(sep, "/"))
							digests.sort()
							digest = "\n".join(digests)
						else:
							with open(filePath, "rb") as f:
								digest = sha512(f.read()).hexdigest()
					except Exception as e:
						print("[{{0:0>{0}}}] \"{{1}}\" -> {{2}}".format(length).format(i, filePath, e))
						continue
					try:
						with open(filePath + ".sha512", "w", encoding = encoding, newline = "\n") as f:
							f.write(digest)
						successCount += 1
						print("[{{0:0>{0}}}] \"{{1}}\" -> {{2}}".format(length).format(i, filePath, digest if digest.isalnum() else digest.split("\n")))
					except Exception as e:
						print("[{{0:0>{0}}}] \"{{1}}\" -> {{2}}".format(length).format(i, filePath, e))
				print("Successfully generated {0} / {1} SHA-512 value file(s) at the success rate of {2:.2f}%. ".format(successCount, totalCount, successCount * 100 / totalCount))
				if successCount == totalCount:
					self.__flag += 0b01000000
					return True
			else:
				print("No SHA-512 value files were generated. ")
		else:
			print("Please compress the webroot directory and check the shell scripts before updating SHA-512. ")
		return False
	def gitPush(self:object, pushConfirmed:bool = False) -> bool: # 0b10111111 | 0b11000000 -> 0b11111111
		if (
			self.__flag & 0b00100000 and self.__flag & 0b00010000 and self.__flag & 0b00001000 and self.__flag & 0b00000100
			and self.__flag & 0b00000010 and self.__flag & 0b00000001 and self.__flag >> 6 >= 2
		):
			self.__flag = self.__flag & 0b00111111 | 0b10000000
			if pushConfirmed is True:
				if "posix" == name:
					choice = True
				else:
					choice = False
					print("Skipped pushing since this is not a Unix-like platform. ")
			else:
				choice = False
				print("Skipped pushing since the push option was not specified. ")
			if choice:
				commitMessage = "Regular Update (HKT {0})".format(datetime.now().strftime("%Y%m%d%H%M%S%f"))
				print("The commit message is \"{0}\". ".format(commitMessage))
				commands = (("git", "add", "."), ("git", "commit", "-m", commitMessage), ("git", "push"))
				for command in commands:
					try:
						result = self.__subprocessRunner.run(command, echoOutput = True)
						if Status.EXIT_SUCCESS != result.returncode:
							print("Failed to execute {0} ({1}). ".format(repr(command), result.returncode))
							return False
					except TimeoutExpired as e:
						print("Failed to execute {0} due to {1}. ".format(repr(command), {"cmd": e.cmd, "timeout": e.timeout}))
						return False
					except Exception as e:
						print("Failed to execute {0} due to {1}. ".format(repr(command), repr(e)))
						return False
				self.__flag |= 0b11000000
			return True
		else:
			print("Please set permissions again before pushing. ")
			return False


def main() -> int:
	# Bootstrap #
	try:
		chdir(abspath(dirname(__file__)))
	except:
		pass
	
	# Parameters #
	srcDirectoryPath = "src"
	webrootName = "webroot"
	databaseFileName = "database.json"
	cppBinaryDirectoryName = "generators"
	actionAFileName, actionBFileName = "actionA.sh", "actionB.sh"
	cacheFilePath = "caches.json"
	selfURL = "https://raw.githubusercontent.com/LRFP-Team/LRFP/main/Detectors/README.json"
	pluginURL = "https://modules.lsposed.org/module-list/{page}.json"
	cppSourceDirectoryPath = "cpp/src"
	cppSourceMainFileName = "generate"
	extensionsExcluded = (".prop", ".sha512")
	
	# Parsing #
	flag, forceCompilation, pushConfirmed, waitingTime = Parser.parse(argv)
	Parser.disableConsoleEchoes()
	
	# Updating #
	try:
		if flag is None:
			try:
				regularUpdater = RegularUpdater(srcDirectoryPath, webrootName, databaseFileName, cppBinaryDirectoryName, actionAFileName, actionBFileName)
				if regularUpdater.gitPull() and regularUpdater.setPermissions() and regularUpdater.loadDatabase() and regularUpdater.checkDatabase():
					DatabaseManager.loadCacheFile(cacheFilePath)
					databaseFlag = (
						regularUpdater.synchronizeDatabase({"D":selfURL, "M":pluginURL}) and regularUpdater.checkDatabase() and regularUpdater.saveDatabase()
						and regularUpdater.compileCPP(cppSourceDirectoryPath, cppSourceMainFileName, forceCompilation = forceCompilation)
						and regularUpdater.compress(extensionsExcluded)
					)
					differenceFlag = regularUpdater.checkShell()
					if databaseFlag and differenceFlag and regularUpdater.updateSHA512() and regularUpdater.setPermissions():
						if not pushConfirmed or regularUpdater.gitPush(pushConfirmed = True):
							exitStatus = Status.EXIT_SUCCESS
						else:
							exitStatus = Status.EXIT_FAILURE
					else:
						exitStatus = Status.EXIT_FAILURE
				else:
					exitStatus = Status.EXIT_FAILURE
			except KeyboardInterrupt:
				print()
				print("The updating process was interrupted by users. ")
				exitStatus = Status.EXIT_INTERRUPTED
			except BaseException as e:
				print()
				print("The updating process was interrupted by {0}. ".format(repr(e)))
				exitStatus = Status.EXIT_SOFTWARE
		elif Status.EXIT_SUCCESS == flag:
			exitStatus = flag
		else:
			exitStatus = Status.EXIT_USAGE
		
		# Exit #
		if 0 == waitingTime:
			print("The execution has finished ({0}). ".format(exitStatus))
			print()
		elif isinstance(waitingTime, (float, int)) and 0 < waitingTime < float("inf"):
			integerTime, timeString = int(waitingTime), str(waitingTime)
			decimalTime = waitingTime - integerTime
			if "e" in timeString:
				timeString = str(integerTime) + ("{0:.9f}".format(decimalTime).strip("0").rstrip(".") if decimalTime >= 1e-9 else "")
			timeStringLength = len(timeString)
			print("Please wait {0} second(s) for automatic exit, or exit manually, for example by pressing ``Ctrl + C`` ({1}). ".format(timeString, exitStatus))
			try:
				print("\rThe countdown is {0} second(s). ".format(timeString, exitStatus), end = "")
				sleep(decimalTime)
				while integerTime >= 1:
					print("\rThe countdown is {{0:>{0}}} second(s). ".format(timeStringLength).format(integerTime, exitStatus), end = "")
					sleep(1)
					integerTime -= 1
			except:
				pass
			print("\rThe countdown is {{0:>{0}}} second(s). ".format(timeStringLength).format(0, exitStatus))
			print("The execution has finished ({0}). ".format(exitStatus))
			print()
		else:
			print("Please press the Enter key to exit ({0}). ".format(exitStatus))
			try:
				getpass("")
			except:
				print()
	finally:
		Parser.restoreConsoleEchoes()
	return exitStatus


if "__main__" == __name__:
	exit(main())