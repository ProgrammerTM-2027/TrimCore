//go:build windows

package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"runtime/debug"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// ============================================================================
// SETTINGS AND DATA STRUCTURES
// ============================================================================

type CustomRule struct {
	ProcessName string  `json:"surec_adi"`
	MaxRamMB    float64 `json:"max_ram_mb"`
	MaxCpuPct   float64 `json:"max_cpu_pct"`
	Action      string  `json:"aksiyon"` // "trim_only", "throttle_only", "both", "kill_on_exceed", "ignore"
	EcoCore     bool    `json:"eko_cekirdek"`
	LowDiskIO   bool    `json:"dusuk_disk_io"`
}

type Settings struct {
	Lang                  string       `json:"dil"`
	Mode                  string       `json:"mod"`
	Profile               string       `json:"profil"`
	AutoCalibration       bool         `json:"oto_kalibrasyon"`
	MonitorIntervalSec    int          `json:"izleme_araligi_sn"`
	MinOptimizeRamMB      float64      `json:"min_optimize_ram_mb"`
	RamThresholdPct       float64      `json:"ram_esik_yuzde"`
	MaxProcessRamMB       float64      `json:"max_surec_ram_mb"`
	CpuThresholdPct       float64      `json:"cpu_esik_yuzde"`
	ConsecutiveTriggerCnt int          `json:"ardisik_tetik_sayi"`
	TrimNewProcess        bool         `json:"yeni_surec_sikist"`
	AutoRestore           bool         `json:"otomatik_iade"`
	GameModeProtect       bool         `json:"oyun_modu_koruma"`
	AutoGamePowerPlan     bool         `json:"oto_oyun_guc_plani"`
	ThrottleBackground    bool         `json:"arka_plan_kisitla"`
	CpuAffinityEnabled    bool         `json:"cpu_affinity_aktif"`
	DiskIoOptimize        bool         `json:"disk_io_optimizasyon"`
	DiskIoThresholdMBs    float64      `json:"disk_io_esik_mbs"`
	AutoTempClean         bool         `json:"oto_temp_temizlik"`
	BrowserOptimize       bool         `json:"tarayici_optimizasyon"`
	WatchdogEnabled       bool         `json:"watchdog_aktif"`
	WatchdogRamMB         float64      `json:"watchdog_ram_mb"`
	WatchdogCpuSec        int          `json:"watchdog_cpu_sn"`
	WatchdogAutoKill      bool         `json:"watchdog_otomatik_sonlandir"`
	BatchPeriodSec        int          `json:"toplu_periyot_sn"`
	MaxLogSizeMB          float64      `json:"max_log_boyut_mb"`
	WindowsStartup        bool         `json:"windows_baslangic"`
	BatteryAutoMode       bool         `json:"pil_oto_mod"`
	QuietHoursEnabled     bool         `json:"sessiz_saat_aktif"`
	QuietStartHour        int          `json:"sessiz_baslangic_saat"`
	QuietEndHour          int          `json:"sessiz_bitis_saat"`
	TrayAlertsEnabled     bool         `json:"tepsi_uyari_aktif"`
	Whitelist             []string     `json:"whitelist"`
	CustomRules           []CustomRule `json:"ozel_kurallar"`
	Port                  string       `json:"port"`
}

type ProcessInfo struct {
	PID           int     `json:"pid"`
	ParentPID     int     `json:"-"`
	Name          string  `json:"isim"`
	RamMB         float64 `json:"ram_mb"`
	CpuPct        float64 `json:"cpu_yuzde"`
	DiskMBs       float64 `json:"disk_mbs"`
	ExePath       string  `json:"exe_path"`
	RunTime       string  `json:"calisma_suresi"`
	Status        string  `json:"durum"`
	Protected     bool    `json:"korumali"`
	IsNew         bool    `json:"yeni"`
	ActiveFocus   bool    `json:"aktif_odak"`
	GameDetected  bool    `json:"oyun_algilandi"`
	AffinityEco   bool    `json:"affinity_eko"`
	LowIO         bool    `json:"dusuk_io"`
	HasCustomRule bool    `json:"ozel_kural"`
	WatchdogAlert bool    `json:"watchdog_uyari"`
}

type DiskInfo struct {
	Drive    string  `json:"surucu"`
	TotalGB  float64 `json:"toplam_gb"`
	FreeGB   float64 `json:"bos_gb"`
	UsagePct float64 `json:"kullanim_pct"`
}

type BatteryStatus struct {
	Available bool   `json:"mevcut"`
	Percent   int    `json:"yuzde"`
	ACOnline  bool   `json:"adaptore_bagli"`
	Charging  bool   `json:"sarj_oluyor"`
	State     string `json:"durum"`
}

type systemPowerStatus struct {
	ACLineStatus        byte
	BatteryFlag         byte
	BatteryLifePercent  byte
	SystemStatusFlag    byte
	BatteryLifeTime     uint32
	BatteryFullLifeTime uint32
}

type HistoryPoint struct {
	Time string  `json:"zaman"`
	Ram  float64 `json:"ram"`
	Cpu  float64 `json:"cpu"`
	Disk float64 `json:"disk"`
}

type SystemStatus struct {
	Time             string         `json:"zaman"`
	SystemUptime     string         `json:"sistem_calisma_suresi"`
	ProcessCount     int            `json:"surec_sayisi"`
	OS               string         `json:"isletim_sistemi"`
	CoreCount        int            `json:"cekirdek_sayisi"`
	ActiveWindow     string         `json:"aktif_pencere"`
	ActivePID        int            `json:"aktif_pid"`
	FullscreenActive bool           `json:"tam_ekran_aktif"`
	GameModeActive   bool           `json:"oyun_modu_aktif"`
	PowerPlan        string         `json:"guc_plani"`
	TotalRamMB       float64        `json:"toplam_ram_mb"`
	UsedRamMB        float64        `json:"kullanilan_ram_mb"`
	RamPct           float64        `json:"ram_yuzde"`
	CpuPct           float64        `json:"cpu_yuzde"`
	TotalDiskMBs     float64        `json:"toplam_disk_mbs"`
	Disks            []DiskInfo     `json:"diskler"`
	SelfRamMB        float64        `json:"arac_ram_mb"`
	ThrottledCount   int            `json:"kisitli_sayisi"`
	TrimCount        int            `json:"sikistirma_sayisi"`
	ReclaimedRamMB   float64        `json:"kazanilan_ram_mb"`
	CleanedDiskMB    float64        `json:"temizlenen_disk_mb"`
	WatchdogAlertCnt int            `json:"watchdog_uyari_sayi"`
	ObserveWouldHit  int            `json:"gozlem_etkilenen_sayi"`
	CpuTempC         float64        `json:"cpu_sicaklik_c"`
	RamTempC         float64        `json:"ram_sicaklik_c"`
	DiskTempC        float64        `json:"disk_sicaklik_c"`
	TempSource       string         `json:"sicaklik_kaynak"`
	Battery          BatteryStatus  `json:"batarya"`
	Settings         Settings       `json:"ayar"`
	Processes        []ProcessInfo  `json:"surecler"`
	History          []HistoryPoint `json:"gecmis"`
	RecentLogs       []string       `json:"son_loglar"`
}

type prevSample struct {
	cpuSec           float64
	ioBytes          uint64
	ts               time.Time
	highCount        int
	criticalCpuSec   int
	prevRamMB        float64
	growthCounter    int
	ruleExceedCount  int
	lastWatchdogTrim time.Time
}

type origProcState struct {
	priority  uint32
	affinity  uintptr
	diskIO    uint32
	hasPrio   bool
	hasAff    bool
	hasDiskIO bool
}

type sysCpuTimes struct {
	idle   uint64
	kernel uint64
	user   uint64
}

var (
	mu                 sync.RWMutex
	currentSettings    Settings
	currentStatus      SystemStatus
	knownPIDs          = make(map[int]bool, 256)
	cpuThrottledPIDs   = make(map[int]string, 64)
	ramTrimmedPIDs     = make(map[int]bool, 64)
	affinityPIDs       = make(map[int]bool, 64)
	lowIOPIDs          = make(map[int]bool, 64)
	manualIOPIDs       = make(map[int]bool, 16)
	lastMode           string
	lastPowerFail      time.Time
	boostedPIDs        = make(map[int]bool, 16)
	watchdogAlertPIDs  = make(map[int]string, 32)
	prevSamples        = make(map[int]prevSample, 256)
	origStates         = make(map[int]origProcState, 64)
	historySeries      = make([]HistoryPoint, 0, 40)
	cachedDisks        []DiskInfo
	lastDiskRead       time.Time
	lastTempRead       time.Time
	cachedCpuTempC     float64
	cachedRamTempC     float64
	cachedDiskTempC    float64
	cachedTempSource   = "N/A"
	lastTrayAlert      time.Time
	lastBatchTrim      time.Time
	lastMemoryFree     time.Time
	lastTempClean      time.Time
	totalTrimCount     int
	totalReclaimedMB   float64
	totalDiskCleanedMB float64
	activePowerPlan    = "Balanced"
	originalPowerGUID  = "381b4222-f694-41f0-9685-ff5bb260df2e"
	firstRun           = true
	configFilePath     = "config.json"
	logFilePath        = "arac.log"
	selfPID            = os.Getpid()
	apiToken           string
	serverHostPort     string
	prevSysCpu         sysCpuTimes
	hasPrevSysCpu      bool
	timerBoostMu       sync.Mutex
	timerBoostActive   bool
	cycleMu            sync.Mutex
)

var systemCriticalProcesses = []string{
	"system", "idle", "registry", "memory compression", "smss.exe", "csrss.exe",
	"wininit.exe", "services.exe", "lsass.exe", "svchost.exe", "winlogon.exe",
	"explorer.exe", "dwm.exe", "fontdrvhost.exe", "sihost.exe", "taskhostw.exe",
	"conhost.exe", "audiodg.exe", "ctfmon.exe", "searchindexer.exe",
	"arac.exe", "trimcore.exe",
}

var browserAndElectron = []string{
	"chrome.exe", "msedge.exe", "firefox.exe", "brave.exe", "opera.exe", "yandex.exe",
	"discord.exe", "telegram.exe", "steam.exe", "steamwebhelper.exe", "epicgameslauncher.exe",
	"spotify.exe", "code.exe", "teams.exe", "slack.exe", "vivaldi.exe",
}

var knownGamesAndHeavyEngines = []string{
	"cs2.exe", "dota2.exe", "gta5.exe", "gtav.exe", "strongholdcrusader.exe", "stronghold2.exe",
	"stronghold3.exe", "valorant-win64-shipping.exe", "tslgame.exe", "fortniteclient-win64-shipping.exe",
	"witcher3.exe", "cyberpunk2077.exe", "rdr2.exe", "blender.exe", "obs64.exe",
	"adobe premiere pro.exe", "resolve.exe", "llama-server.exe", "ollama.exe",
	"unrealengine.exe", "ue4editor.exe", "unrealeditor.exe",
}

// ============================================================================
// WINDOWS NATIVE API DEFINITIONS (ZERO EXTERNAL DEPENDENCIES)
// ============================================================================

var (
	modKernel32                   = syscall.NewLazyDLL("kernel32.dll")
	modPsapi                      = syscall.NewLazyDLL("psapi.dll")
	modUser32                     = syscall.NewLazyDLL("user32.dll")
	modShell32                    = syscall.NewLazyDLL("shell32.dll")
	modNtdll                      = syscall.NewLazyDLL("ntdll.dll")
	modAdvapi32                   = syscall.NewLazyDLL("advapi32.dll")
	procGlobalMemoryStatusEx      = modKernel32.NewProc("GlobalMemoryStatusEx")
	procCreateToolhelp32Snapshot  = modKernel32.NewProc("CreateToolhelp32Snapshot")
	procProcess32FirstW           = modKernel32.NewProc("Process32FirstW")
	procProcess32NextW            = modKernel32.NewProc("Process32NextW")
	procOpenProcess               = modKernel32.NewProc("OpenProcess")
	procCloseHandle               = modKernel32.NewProc("CloseHandle")
	procGetCurrentProcess         = modKernel32.NewProc("GetCurrentProcess")
	procGetProcessTimes           = modKernel32.NewProc("GetProcessTimes")
	procQueryFullProcessImageName = modKernel32.NewProc("QueryFullProcessImageNameW")
	procGetTickCount64            = modKernel32.NewProc("GetTickCount64")
	procGetSystemTimes            = modKernel32.NewProc("GetSystemTimes")
	procGetSystemPowerStatus      = modKernel32.NewProc("GetSystemPowerStatus")
	procGetProcessIoCounters      = modKernel32.NewProc("GetProcessIoCounters")
	procGetPriorityClass          = modKernel32.NewProc("GetPriorityClass")
	procSetPriorityClass          = modKernel32.NewProc("SetPriorityClass")
	procSetProcessAffinityMask    = modKernel32.NewProc("SetProcessAffinityMask")
	procGetProcessAffinityMask    = modKernel32.NewProc("GetProcessAffinityMask")
	procTerminateProcess          = modKernel32.NewProc("TerminateProcess")
	procSetProcessWorkingSetSize  = modKernel32.NewProc("SetProcessWorkingSetSize")
	procGetDiskFreeSpaceExW       = modKernel32.NewProc("GetDiskFreeSpaceExW")
	procGetLogicalDrives          = modKernel32.NewProc("GetLogicalDrives")
	procCreateMutexW              = modKernel32.NewProc("CreateMutexW")
	procEmptyWorkingSet           = modPsapi.NewProc("EmptyWorkingSet")
	procGetProcessMemoryInfo      = modPsapi.NewProc("GetProcessMemoryInfo")
	procGetForegroundWindow       = modUser32.NewProc("GetForegroundWindow")
	procGetWindowRect             = modUser32.NewProc("GetWindowRect")
	procGetWindowLongW            = modUser32.NewProc("GetWindowLongW")
	procGetWindowTextW            = modUser32.NewProc("GetWindowTextW")
	procGetSystemMetrics          = modUser32.NewProc("GetSystemMetrics")
	procGetWindowThreadProcessId  = modUser32.NewProc("GetWindowThreadProcessId")
	procMessageBoxW               = modUser32.NewProc("MessageBoxW")
	procRegisterClassExW          = modUser32.NewProc("RegisterClassExW")
	procCreateWindowExW           = modUser32.NewProc("CreateWindowExW")
	procDefWindowProcW            = modUser32.NewProc("DefWindowProcW")
	procDestroyWindow             = modUser32.NewProc("DestroyWindow")
	procGetMessageW               = modUser32.NewProc("GetMessageW")
	procTranslateMessage          = modUser32.NewProc("TranslateMessage")
	procDispatchMessageW          = modUser32.NewProc("DispatchMessageW")
	procPostMessageW              = modUser32.NewProc("PostMessageW")
	procPostQuitMessage           = modUser32.NewProc("PostQuitMessage")
	procGetCursorPos              = modUser32.NewProc("GetCursorPos")
	procSetForegroundWindow       = modUser32.NewProc("SetForegroundWindow")
	procCreatePopupMenu           = modUser32.NewProc("CreatePopupMenu")
	procAppendMenuW               = modUser32.NewProc("AppendMenuW")
	procTrackPopupMenu            = modUser32.NewProc("TrackPopupMenu")
	procDestroyMenu               = modUser32.NewProc("DestroyMenu")
	procCreateIcon                = modUser32.NewProc("CreateIcon")
	procDestroyIcon               = modUser32.NewProc("DestroyIcon")
	procRegisterWindowMessageW    = modUser32.NewProc("RegisterWindowMessageW")
	procGetModuleHandleW          = modKernel32.NewProc("GetModuleHandleW")
	procShellNotifyIconW          = modShell32.NewProc("Shell_NotifyIconW")
	procNtSetInformationProcess   = modNtdll.NewProc("NtSetInformationProcess")
	procNtQueryInformationProcess = modNtdll.NewProc("NtQueryInformationProcess")
	procNtSetSystemInformation    = modNtdll.NewProc("NtSetSystemInformation")
	procNtSetTimerResolution      = modNtdll.NewProc("NtSetTimerResolution")
	procRegOpenKeyExW             = modAdvapi32.NewProc("RegOpenKeyExW")
	procRegSetValueExW            = modAdvapi32.NewProc("RegSetValueExW")
	procRegDeleteValueW           = modAdvapi32.NewProc("RegDeleteValueW")
	procRegCloseKey               = modAdvapi32.NewProc("RegCloseKey")
	procOpenProcessToken          = modAdvapi32.NewProc("OpenProcessToken")
	procLookupPrivilegeValueW     = modAdvapi32.NewProc("LookupPrivilegeValueW")
	procAdjustTokenPrivileges     = modAdvapi32.NewProc("AdjustTokenPrivileges")
)

const (
	th32csSnapProcess              = 0x00000002
	processTerminate               = 0x0001
	processVmRead                  = 0x0010
	processSetQuota                = 0x0100
	processSetInformation          = 0x0200
	processQueryInformation        = 0x0400
	processQueryLimitedInformation = 0x1000
	normalPriorityClass            = 0x00000020
	belowNormalPriorityClass       = 0x00004000
	aboveNormalPriorityClass       = 0x00008000
	processIoPriorityInfoClass     = 33
	ioPriorityVeryLow              = 0
	ioPriorityNormal               = 2
	errorAlreadyExists             = 183
	hkeyCurrentUser                = 0x80000001
	keySetValue                    = 0x0002
	regSz                          = 1
	tokenAdjustPrivileges          = 0x0020
	tokenQuery                     = 0x0008
	sePrivilegeEnabled             = 0x00000002
	createNoWindow                 = 0x08000000
	mbIconError                    = 0x00000010
	wmApp                          = 0x8000
	wmTrayIcon                     = wmApp + 1
	wmCommand                      = 0x0111
	wmDestroy                      = 0x0002
	wmEndSession                   = 0x0016
	wsCaption                      = 0x00C00000
	highPerfGUID                   = "8c5e7fda-e8bf-4a96-9a85-a6e23a8c635c"
	wmLButtonDblClk                = 0x0203
	wmRButtonUp                    = 0x0205
	wmLButtonUp                    = 0x0202
	mfString                       = 0x00000000
	mfSeparator                    = 0x00000800
	tpmLeftAlign                   = 0x0000
	tpmBottomAlign                 = 0x0020
	tpmReturnCmd                   = 0x0100
	nifMessage                     = 0x00000001
	nifIcon                        = 0x00000002
	nifTip                         = 0x00000004
	nifInfo                        = 0x00000010
	nimAdd                         = 0x00000000
	nimDelete                      = 0x00000002
	idTrayOpenPanel                = 2001
	idTrayTrimRam                  = 2002
	idTrayCleanTemp                = 2003
	idTrayRestoreAll               = 2004
	idTrayToggleMode               = 2005
	idTrayQuit                     = 2099
)

type winPoint struct {
	X, Y int32
}

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type winMsg struct {
	Hwnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

type winRect struct {
	Left, Top, Right, Bottom int32
}

type memStatusEx struct {
	cbLength                uint32
	dwMemoryLoad            uint32
	ullTotalPhys            uint64
	ullAvailPhys            uint64
	ullTotalPageFile        uint64
	ullAvailPageFile        uint64
	ullTotalVirtual         uint64
	ullAvailVirtual         uint64
	ullAvailExtendedVirtual uint64
}

type processEntry32 struct {
	dwSize              uint32
	cntUsage            uint32
	th32ProcessID       uint32
	th32DefaultHeapID   uintptr
	th32ModuleID        uint32
	cntThreads          uint32
	th32ParentProcessID uint32
	pcPriClassBase      int32
	dwFlags             uint32
	szExeFile           [260]uint16
}

type processMemoryCounters struct {
	cb                         uint32
	pageFaultCount             uint32
	peakWorkingSetSize         uintptr
	workingSetSize             uintptr
	quotaPeakPagedPoolUsage    uintptr
	quotaPagedPoolUsage        uintptr
	quotaPeakNonPagedPoolUsage uintptr
	quotaNonPagedPoolUsage     uintptr
	pagefileUsage              uintptr
	peakPagefileUsage          uintptr
}

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type fileTime struct {
	dwLowDateTime  uint32
	dwHighDateTime uint32
}

type luid struct {
	LowPart  uint32
	HighPart int32
}

type tokenPrivileges struct {
	PrivilegeCount uint32
	Luid           luid
	Attributes     uint32
}

type notifyIconData struct {
	cbSize           uint32
	hWnd             uintptr
	uID              uint32
	uFlags           uint32
	uCallbackMessage uint32
	hIcon            uintptr
	szTip            [128]uint16
	dwState          uint32
	dwStateMask      uint32
	szInfo           [256]uint16
	uVersion         uint32
	szInfoTitle      [64]uint16
	dwInfoFlags      uint32
}

func fileTimeToUint64(ft fileTime) uint64 {
	return (uint64(ft.dwHighDateTime) << 32) | uint64(ft.dwLowDateTime)
}

func fileTimeToSeconds(ft fileTime) float64 {
	return float64(fileTimeToUint64(ft)) / 1e7
}

func fileTimeToTime(ft fileTime) time.Time {
	const windowsToUnixEpoch = 116444736000000000
	v := fileTimeToUint64(ft)
	if v < windowsToUnixEpoch {
		return time.Time{}
	}
	return time.Unix(0, int64(v-windowsToUnixEpoch)*100)
}

func formatElapsed(d time.Duration) string {
	if d < 0 {
		d = 0
	}
	days := int(d / (24 * time.Hour))
	d -= time.Duration(days) * 24 * time.Hour
	hours := int(d / time.Hour)
	d -= time.Duration(hours) * time.Hour
	minutes := int(d / time.Minute)
	if days > 0 {
		return fmt.Sprintf("%dd %02dh", days, hours)
	}
	if hours > 0 {
		return fmt.Sprintf("%dh %02dm", hours, minutes)
	}
	return fmt.Sprintf("%dm", minutes)
}

func readBatteryStatus() BatteryStatus {
	var native systemPowerStatus
	r, _, _ := procGetSystemPowerStatus.Call(uintptr(unsafe.Pointer(&native)))
	if r == 0 || native.BatteryFlag&128 != 0 { // 128: no battery, 255: unknown
		return BatteryStatus{Available: false, Percent: -1, State: "No battery / unavailable"}
	}
	result := BatteryStatus{Available: true, Percent: -1}
	if native.BatteryLifePercent != 255 {
		result.Percent = int(native.BatteryLifePercent)
	}
	result.ACOnline = native.ACLineStatus == 1
	result.Charging = native.BatteryFlag&8 != 0
	switch {
	case result.Charging:
		result.State = "Charging"
	case result.ACOnline:
		result.State = "Plugged in"
	case native.BatteryFlag&1 != 0:
		result.State = "On battery"
	default:
		result.State = "Battery status unknown"
	}
	return result
}

func isQuietHour(s Settings) bool {
	if !s.QuietHoursEnabled {
		return false
	}
	h := time.Now().Hour()
	if s.QuietStartHour == s.QuietEndHour {
		return false
	}
	if s.QuietStartHour < s.QuietEndHour {
		return h >= s.QuietStartHour && h < s.QuietEndHour
	}
	return h >= s.QuietStartHour || h < s.QuietEndHour
}

func showTrayBalloon(title, msg string) {
	if trayHwnd == 0 {
		return
	}
	var nid notifyIconData
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = trayHwnd
	nid.uID = 1001
	nid.uFlags = nifInfo
	tPtr, _ := syscall.UTF16FromString(title)
	copy(nid.szInfoTitle[:], tPtr)
	mPtr, _ := syscall.UTF16FromString(msg)
	copy(nid.szInfo[:], mPtr)
	nid.dwInfoFlags = 0x00000002 // NIIF_WARNING
	_, _, _ = procShellNotifyIconW.Call(0x00000001 /* NIM_MODIFY */, uintptr(unsafe.Pointer(&nid)))
}

func readHardwareTemps() (cpuC, ramC, diskC float64, source string) {
	// Zero-dep PowerShell probe:
	// 1) CPU/Motherboard: MSAcpi_ThermalZoneTemperature (tenths of Kelvin)
	// 2) Disk: MSFT_PhysicalDisk -> Get-StorageReliabilityCounter
	// 3) RAM/DIMM: Check LibreHardwareMonitor/OpenHardwareMonitor WMI namespaces if installed (optional bridge)
	psScript := `$t=0; $r=0; $d=0; $src=""; ` +
		`try { $z=Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature -ErrorAction Stop | Select-Object -First 1; if($z){ $t=[math]::Round(($z.CurrentTemperature/10)-273.15,1); $src="ACPI" } } catch {}; ` +
		`try { $p=Get-CimInstance -Namespace root/Microsoft/Windows/Storage -ClassName MSFT_PhysicalDisk -ErrorAction Stop | Get-StorageReliabilityCounter -ErrorAction Stop | Where-Object { $_.Temperature -gt 0 } | Select-Object -First 1; if($p){ $d=[double]$p.Temperature; $src=($src+" Storage").Trim() } } catch {}; ` +
		`foreach($ns in @("root/LibreHardwareMonitor","root/OpenHardwareMonitor")){ try { $sensors=Get-CimInstance -Namespace $ns -ClassName Sensor -Filter "SensorType='Temperature'" -ErrorAction Stop; foreach($s in $sensors){ if($r -eq 0 -and ($s.Name -match "Memory|DIMM|RAM")){ $r=[math]::Round([double]$s.Value,1); $src=($src+" LHM").Trim() } if($t -eq 0 -and ($s.Name -match "CPU|Core")){ $t=[math]::Round([double]$s.Value,1) } if($d -eq 0 -and ($s.Name -match "Disk|SSD|NVMe|HDD")){ $d=[math]::Round([double]$s.Value,1) } } } catch {} }; ` +
		`Write-Output "$t|$r|$d|$src"`
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	probe := exec.CommandContext(ctx, "powershell", "-NoProfile", "-NonInteractive", "-Command", psScript)
	probe.SysProcAttr = &syscall.SysProcAttr{HideWindow: true, CreationFlags: createNoWindow}
	out, err := probe.Output()
	if err == nil {
		parts := strings.Split(strings.TrimSpace(string(out)), "|")
		if len(parts) >= 3 {
			if v, e := strconv.ParseFloat(strings.TrimSpace(parts[0]), 64); e == nil && v > 0 && v < 125 {
				cpuC = v
			}
			if v, e := strconv.ParseFloat(strings.TrimSpace(parts[1]), 64); e == nil && v > 0 && v < 110 {
				ramC = v
			}
			if v, e := strconv.ParseFloat(strings.TrimSpace(parts[2]), 64); e == nil && v > 0 && v < 110 {
				diskC = v
			}
			if len(parts) >= 4 && strings.TrimSpace(parts[3]) != "" {
				source = strings.TrimSpace(parts[3])
			}
		}
	}
	if source == "" {
		source = "No Sensor / Run as Admin"
	} else if ramC == 0 {
		source += " (RAM requires LHM/OHM or SMBus)"
	}
	return cpuC, ramC, diskC, source
}

func getSystemUptime() string {
	ms, _, _ := procGetTickCount64.Call()
	return formatElapsed(time.Duration(ms) * time.Millisecond)
}

func getProcessImagePath(h uintptr) string {
	buf := make([]uint16, 1024) // small buffer: this runs for every process each cycle
	size := uint32(len(buf))
	ok, _, _ := procQueryFullProcessImageName.Call(h, 0, uintptr(unsafe.Pointer(&buf[0])), uintptr(unsafe.Pointer(&size)))
	if ok == 0 || size == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:size])
}

func hiddenCmd(name string, args ...string) *exec.Cmd {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{
		HideWindow:    true,
		CreationFlags: createNoWindow,
	}
	return cmd
}

func showMessageBox(title, message string, flags uintptr) {
	tPtr, _ := syscall.UTF16PtrFromString(title)
	mPtr, _ := syscall.UTF16PtrFromString(message)
	_, _, _ = procMessageBoxW.Call(0, uintptr(unsafe.Pointer(mPtr)), uintptr(unsafe.Pointer(tPtr)), flags)
}

func initPaths() {
	exePath, err := os.Executable()
	if err == nil {
		dir := filepath.Dir(exePath)
		configFilePath = filepath.Join(dir, "config.json")
		logFilePath = filepath.Join(dir, "arac.log")
	}
}

func generateAPIToken() string {
	b := make([]byte, 24)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// ============================================================================
// SINGLE-INSTANCE AND SYSTEM TRAY
// ============================================================================

var (
	trayHwnd           uintptr
	trayIconHandle     uintptr
	trayPanelURL       string
	trayTaskbarCreated uint32
)

func checkSingleInstance(addr string) bool {
	name, _ := syscall.UTF16PtrFromString("Local\\TrimCoreSingleInstanceMutex")
	h, _, err := procCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(name)))
	if h != 0 && err == syscall.Errno(errorAlreadyExists) {
		openPanelInBrowser("http://" + addr)
		return false
	}
	return true
}

func openPanelInBrowser(url string) {
	if url == "" {
		return
	}
	_ = hiddenCmd("rundll32", "url.dll,FileProtocolHandler", url).Start()
}

func createCustomTrayIcon() uintptr {
	const w, h = 16, 16
	andMask := make([]byte, (w*h)/8)
	xorMask := make([]byte, w*h*4)
	for y := 0; y < h; y++ {
		for x := 0; x < w; x++ {
			idx := (y*w + x) * 4
			inFrame := x >= 1 && x <= 14 && y >= 1 && y <= 14
			inInner := x >= 3 && x <= 12 && y >= 3 && y <= 12
			inBar := (y >= 6 && y <= 9 && x >= 4 && x <= 11) || (x >= 7 && x <= 8 && y >= 4 && y <= 11)
			if !inFrame {
				bitIdx := y*w + x
				andMask[bitIdx/8] |= 1 << uint(7-(bitIdx%8))
			} else if inBar {
				xorMask[idx+0] = 160
				xorMask[idx+1] = 250
				xorMask[idx+2] = 56
				xorMask[idx+3] = 255
			} else if inInner {
				xorMask[idx+0] = 248
				xorMask[idx+1] = 189
				xorMask[idx+2] = 56
				xorMask[idx+3] = 255
			} else {
				xorMask[idx+0] = 30
				xorMask[idx+1] = 23
				xorMask[idx+2] = 15
				xorMask[idx+3] = 255
			}
		}
	}
	hIcon, _, _ := procCreateIcon.Call(0, uintptr(w), uintptr(h), 1, 32, uintptr(unsafe.Pointer(&andMask[0])), uintptr(unsafe.Pointer(&xorMask[0])))
	return hIcon
}

func addTrayIcon(hwnd uintptr, showBalloon bool, firstSetup bool) {
	var nid notifyIconData
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = hwnd
	nid.uID = 1001
	nid.uFlags = nifMessage | nifTip
	if showBalloon {
		nid.uFlags |= nifInfo
	}
	nid.uCallbackMessage = wmTrayIcon
	if trayIconHandle != 0 {
		nid.uFlags |= nifIcon
		nid.hIcon = trayIconHandle
	}
	tip, _ := syscall.UTF16FromString("TrimCore — " + trayPanelURL)
	copy(nid.szTip[:], tip)

	if showBalloon {
		title, _ := syscall.UTF16FromString("TrimCore Active")
		copy(nid.szInfoTitle[:], title)
		msg := "Running in tray. Click icon for Web Panel or Exit. URL: " + trayPanelURL
		if firstSetup {
			msg = "TrimCore started in tray! Click icon anytime to open Web Panel or Exit."
		}
		info, _ := syscall.UTF16FromString(msg)
		copy(nid.szInfo[:], info)
		nid.dwInfoFlags = 0x00000001
	}
	_, _, _ = procShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
}

func getTrayTexts(lang string) (openTxt, trimTxt, cleanTxt, restoreTxt, modeTxt, quitTxt string) {
	switch lang {
	case "tr":
		return "Web Panelini Aç", "Şimdi RAM Sıkıştır", "Temp Dosyalarını Temizle", "Tüm İşlemleri İade Et", "Mod Değiştir (Enforce / Observe)", "TrimCore'u Kapat"
	case "ru":
		return "Открыть веб-панель", "Сжать RAM сейчас", "Очистить Temp файлы", "Восстановить все процессы", "Сменить режим (Enforce / Observe)", "Выход из TrimCore"
	case "tk":
		return "Web Panelini Aç", "Häzir RAM Gys", "Temp Faýllaryny Arassala", "Ähli Prosesleri Yzyna Gaýtar", "Tertibi Üýtget (Enforce / Observe)", "TrimCore-dan Çyk"
	default:
		return "Open Web Panel (Dashboard)", "Trim RAM Now", "Clean Temp Files", "Restore All Processes", "Toggle Mode (Enforce / Observe)", "Exit TrimCore"
	}
}

func showTrayMenu(hwnd uintptr) {
	hMenu, _, _ := procCreatePopupMenu.Call()
	if hMenu == 0 {
		return
	}
	defer procDestroyMenu.Call(hMenu)

	mu.RLock()
	lang := currentSettings.Lang
	mode := currentSettings.Mode
	mu.RUnlock()

	openTxt, trimTxt, cleanTxt, restoreTxt, modeTxt, quitTxt := getTrayTexts(lang)
	modeLabel := fmt.Sprintf("%s [%s]", modeTxt, strings.ToUpper(mode))

	items := []struct {
		id   uintptr
		text string
	}{
		{idTrayOpenPanel, openTxt},
		{idTrayTrimRam, trimTxt},
		{idTrayCleanTemp, cleanTxt},
		{idTrayRestoreAll, restoreTxt},
		{idTrayToggleMode, modeLabel},
	}
	for _, it := range items {
		p, _ := syscall.UTF16PtrFromString(it.text)
		_, _, _ = procAppendMenuW.Call(hMenu, mfString, it.id, uintptr(unsafe.Pointer(p)))
	}
	_, _, _ = procAppendMenuW.Call(hMenu, mfSeparator, 0, 0)
	qPtr, _ := syscall.UTF16PtrFromString(quitTxt)
	_, _, _ = procAppendMenuW.Call(hMenu, mfString, idTrayQuit, uintptr(unsafe.Pointer(qPtr)))

	var pt winPoint
	_, _, _ = procGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	_, _, _ = procSetForegroundWindow.Call(hwnd)
	cmd, _, _ := procTrackPopupMenu.Call(hMenu, tpmLeftAlign|tpmBottomAlign|tpmReturnCmd, uintptr(pt.X), uintptr(pt.Y), 0, hwnd, 0)
	if cmd != 0 {
		_, _, _ = procPostMessageW.Call(hwnd, wmCommand, cmd, 0)
	}
}

func handleTrayCommand(cmd uintptr) {
	switch cmd {
	case idTrayOpenPanel:
		openPanelInBrowser(trayPanelURL)
	case idTrayTrimRam:
		go func() {
			count, reclaimed := trimAllEligible(false)
			writeLog("TRAY", fmt.Sprintf("RAM trimmed from tray (%d processes, %.1f MB reclaimed).", count, reclaimed))
			runCycle()
		}()
	case idTrayCleanTemp:
		go func() {
			freed := cleanTempFiles()
			mu.Lock()
			totalDiskCleanedMB += freed
			mu.Unlock()
			writeLog("TRAY", fmt.Sprintf("Temp cleaned from tray (%.1f MB).", freed))
			runCycle()
		}()
	case idTrayRestoreAll:
		go func() {
			n := restoreAllProcesses()
			writeLog("TRAY", fmt.Sprintf("Restored %d processes from system tray.", n))
			runCycle()
		}()
	case idTrayToggleMode:
		mu.Lock()
		if currentSettings.Mode == "enforce" {
			currentSettings.Mode = "observe"
		} else {
			currentSettings.Mode = "enforce"
		}
		newMode := currentSettings.Mode
		saveSettingsUnlocked()
		mu.Unlock()
		writeLog("TRAY", "Mode switched from tray -> "+strings.ToUpper(newMode))
		go runCycle()
	case idTrayQuit:
		gracefulShutdown("TrimCore closed from system tray.")
	}
}

func trayWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	if trayTaskbarCreated != 0 && msg == trayTaskbarCreated {
		addTrayIcon(hwnd, false, false)
		return 0
	}
	switch msg {
	case wmTrayIcon:
		ev := uint32(lParam & 0xFFFF)
		if ev == wmRButtonUp || ev == wmLButtonUp || ev == wmLButtonDblClk {
			if ev == wmLButtonDblClk {
				openPanelInBrowser(trayPanelURL)
				return 0
			}
			showTrayMenu(hwnd)
			return 0
		}
	case wmCommand:
		handleTrayCommand(wParam & 0xFFFF)
		return 0
	case wmEndSession:
		if wParam != 0 {
			gracefulShutdown("Windows session ending.")
		}
		return 0
	case wmDestroy:
		removeTrayIcon()
		_, _, _ = procPostQuitMessage.Call(0)
		return 0
	}
	r, _, _ := procDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func startTrayLoop(addr string, firstSetup bool) {
	trayPanelURL = "http://" + addr
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()

		tcName, _ := syscall.UTF16PtrFromString("TaskbarCreated")
		tcMsg, _, _ := procRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tcName)))
		trayTaskbarCreated = uint32(tcMsg)

		hInst, _, _ := procGetModuleHandleW.Call(0)
		clsName, _ := syscall.UTF16PtrFromString("TrimCoreTrayWndClass")
		wndName, _ := syscall.UTF16PtrFromString("TrimCoreTrayWindow")

		var wc wndClassExW
		wc.CbSize = uint32(unsafe.Sizeof(wc))
		wc.LpfnWndProc = syscall.NewCallback(trayWndProc)
		wc.HInstance = hInst
		wc.LpszClassName = clsName

		_, _, _ = procRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
		hwnd, _, _ := procCreateWindowExW.Call(0, uintptr(unsafe.Pointer(clsName)), uintptr(unsafe.Pointer(wndName)), 0, 0, 0, 0, 0, 0, 0, hInst, 0)
		if hwnd == 0 {
			return
		}
		trayHwnd = hwnd
		trayIconHandle = createCustomTrayIcon()
		addTrayIcon(hwnd, true, firstSetup)

		var m winMsg
		for {
			ret, _, _ := procGetMessageW.Call(uintptr(unsafe.Pointer(&m)), 0, 0, 0)
			if int32(ret) <= 0 {
				break
			}
			_, _, _ = procTranslateMessage.Call(uintptr(unsafe.Pointer(&m)))
			_, _, _ = procDispatchMessageW.Call(uintptr(unsafe.Pointer(&m)))
		}
	}()
}

func removeTrayIcon() {
	if trayHwnd == 0 && trayIconHandle == 0 {
		return
	}
	var nid notifyIconData
	nid.cbSize = uint32(unsafe.Sizeof(nid))
	nid.hWnd = trayHwnd
	nid.uID = 1001
	_, _, _ = procShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))
	if trayIconHandle != 0 {
		_, _, _ = procDestroyIcon.Call(trayIconHandle)
		trayIconHandle = 0
	}
}

func setWindowsStartup(enabled bool) {
	subKey, _ := syscall.UTF16PtrFromString(`Software\Microsoft\Windows\CurrentVersion\Run`)
	valName, _ := syscall.UTF16PtrFromString("TrimCore")
	var hKey uintptr
	r, _, _ := procRegOpenKeyExW.Call(hkeyCurrentUser, uintptr(unsafe.Pointer(subKey)), 0, keySetValue, uintptr(unsafe.Pointer(&hKey)))
	if r != 0 {
		return
	}
	defer procRegCloseKey.Call(hKey)

	if enabled {
		exePath, err := os.Executable()
		if err != nil {
			return
		}
		cmdStr := fmt.Sprintf(`"%s" --silent`, exePath)
		data, _ := syscall.UTF16FromString(cmdStr)
		_, _, _ = procRegSetValueExW.Call(hKey, uintptr(unsafe.Pointer(valName)), 0, regSz, uintptr(unsafe.Pointer(&data[0])), uintptr(len(data)*2))
	} else {
		_, _, _ = procRegDeleteValueW.Call(hKey, uintptr(unsafe.Pointer(valName)))
	}
}

func gracefulShutdown(reason string) {
	cycleMu.Lock() // never unlocked: no new cycle may re-throttle while exiting
	restoreAllLocked()
	writeLog("EXIT", reason)
	removeTrayIcon()
	if trayHwnd != 0 {
		_, _, _ = procDestroyWindow.Call(trayHwnd)
	}
	os.Exit(0)
}

// ============================================================================
// MAIN ENTRY POINT
// ============================================================================

func main() {
	initPaths()
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(24 * 1024 * 1024)

	firstSetup := false
	if _, err := os.Stat(configFilePath); os.IsNotExist(err) {
		firstSetup = true
	}

	loadSettings(firstSetup)
	if guid := getActivePowerPlanGUID(); guid != "" {
		originalPowerGUID = guid
	}

	addr := "127.0.0.1:" + currentSettings.Port
	serverHostPort = addr
	apiToken = generateAPIToken()

	if !checkSingleInstance(addr) {
		os.Exit(0)
	}

	silentMode := false
	for _, arg := range os.Args[1:] {
		if arg == "--silent" {
			silentMode = true
		}
	}

	mu.Lock()
	currentStatus.Time = time.Now().Format("15:04:05")
	currentStatus.OS = runtime.GOOS + "/" + runtime.GOARCH
	currentStatus.CoreCount = runtime.NumCPU()
	currentStatus.Settings = currentSettings
	mu.Unlock()

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		msg := fmt.Sprintf("Port %s is already in use or unavailable:\n%v", currentSettings.Port, err)
		showMessageBox("TrimCore - Port Error", msg, mbIconError)
		removeTrayIcon()
		os.Exit(1)
	}

	writeLog("START", fmt.Sprintf("Zero-Config Engine Ready | Mode=%s | Interval=%ds | AutoCal=%v", currentSettings.Mode, currentSettings.MonitorIntervalSec, currentSettings.AutoCalibration))

	go func() {
		runCycle()
		for {
			mu.RLock()
			sec := currentSettings.MonitorIntervalSec
			mu.RUnlock()
			if sec < 1 {
				sec = 1
			}
			time.Sleep(time.Duration(sec) * time.Second)
			runCycle()
		}
	}()

	mux := http.NewServeMux()
	mux.HandleFunc("/", serveUI)
	mux.HandleFunc("/api/durum", apiStatus)
	mux.HandleFunc("/api/ayar", apiUpdateSettings)
	mux.HandleFunc("/api/surec-islem", apiProcessAction)
	mux.HandleFunc("/api/ram-hepsi", apiTrimAllRam)
	mux.HandleFunc("/api/disk-temizle", apiCleanDisk)
	mux.HandleFunc("/api/tumunu-iade", apiRestoreAll)
	mux.HandleFunc("/api/export", apiExportConfig)
	mux.HandleFunc("/api/import", apiImportConfig)
	mux.HandleFunc("/api/cikis", apiExit)

	startTrayLoop(addr, firstSetup)
	defer removeTrayIcon()

	if !silentMode {
		openPanelInBrowser("http://" + addr)
	}

	srv := &http.Server{
		Addr:              addr,
		Handler:           securityMiddleware(mux),
		ReadHeaderTimeout: 5 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       15 * time.Second,
	}

	fmt.Printf("TrimCore ready -> http://%s\n", srv.Addr)
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		fmt.Printf("Server error: %v\n", err)
		removeTrayIcon()
		os.Exit(1)
	}
}

func isValidLang(d string) bool {
	return d == "en" || d == "ru" || d == "tr" || d == "tk"
}

func getSystemTotalRamMB() float64 {
	var ms memStatusEx
	ms.cbLength = uint32(unsafe.Sizeof(ms))
	if r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms))); r != 0 && ms.ullTotalPhys > 0 {
		return float64(ms.ullTotalPhys) / 1024.0 / 1024.0
	}
	return 8192
}

func calibrateForHardware(s *Settings) {
	totMB := getSystemTotalRamMB()
	if totMB <= 4500 {
		s.MinOptimizeRamMB = 0.5
		s.MaxProcessRamMB = 160
		s.RamThresholdPct = 65
		s.WatchdogRamMB = 900
		s.BatchPeriodSec = 10
	} else if totMB <= 9000 {
		s.MinOptimizeRamMB = 1.0
		s.MaxProcessRamMB = 280
		s.RamThresholdPct = 72
		s.WatchdogRamMB = 1500
		s.BatchPeriodSec = 15
	} else {
		s.MinOptimizeRamMB = 2.0
		s.MaxProcessRamMB = 450
		s.RamThresholdPct = 78
		s.WatchdogRamMB = 2500
		s.BatchPeriodSec = 20
	}
}

func defaultSettings() Settings {
	return Settings{
		Lang:                  "en",
		Mode:                  "enforce",
		Profile:               "auto",
		AutoCalibration:       true,
		MonitorIntervalSec:    1,
		MinOptimizeRamMB:      1.0,
		RamThresholdPct:       75.0,
		MaxProcessRamMB:       350.0,
		CpuThresholdPct:       45.0,
		ConsecutiveTriggerCnt: 1,
		TrimNewProcess:        true,
		AutoRestore:           true,
		GameModeProtect:       true,
		AutoGamePowerPlan:     true,
		ThrottleBackground:    true,
		CpuAffinityEnabled:    true,
		DiskIoOptimize:        true,
		DiskIoThresholdMBs:    8.0,
		AutoTempClean:         false,
		BrowserOptimize:       true,
		WatchdogEnabled:       true,
		WatchdogRamMB:         1800.0,
		WatchdogCpuSec:        15,
		WatchdogAutoKill:      false,
		BatchPeriodSec:        20,
		MaxLogSizeMB:          2.0,
		WindowsStartup:        false,
		BatteryAutoMode:       true,
		QuietHoursEnabled:     false,
		QuietStartHour:        23,
		QuietEndHour:          7,
		TrayAlertsEnabled:     true,
		Whitelist:             []string{"nginx", "postgres", "mysql"},
		CustomRules:           []CustomRule{},
		Port:                  "8090",
	}
}

func validateSettings(s *Settings) error {
	if !isValidLang(s.Lang) {
		s.Lang = "en"
	}
	if s.Mode != "observe" && s.Mode != "enforce" {
		s.Mode = "enforce"
	}
	if s.MonitorIntervalSec < 1 || s.MonitorIntervalSec > 3600 {
		return fmt.Errorf("monitor interval must be between 1 and 3600 seconds")
	}
	if s.MinOptimizeRamMB <= 0 {
		return fmt.Errorf("min_optimize_ram_mb must be > 0")
	}
	if s.MaxProcessRamMB <= 0 {
		return fmt.Errorf("max_surec_ram_mb must be > 0")
	}
	if s.RamThresholdPct <= 0 || s.RamThresholdPct > 100 {
		return fmt.Errorf("ram_esik_yuzde must be between 1 and 100")
	}
	if s.CpuThresholdPct <= 0 || s.CpuThresholdPct > 100 {
		return fmt.Errorf("cpu_esik_yuzde must be between 1 and 100")
	}
	if s.DiskIoThresholdMBs <= 0 {
		return fmt.Errorf("disk_io_esik_mbs must be > 0")
	}
	if s.BatchPeriodSec < 0 || s.BatchPeriodSec > 86400 {
		return fmt.Errorf("toplu_periyot_sn must be between 0 and 86400")
	}
	if s.WatchdogRamMB <= 0 {
		return fmt.Errorf("watchdog_ram_mb must be > 0")
	}
	if s.WatchdogCpuSec <= 0 {
		return fmt.Errorf("watchdog_cpu_sn must be > 0")
	}
	if s.MaxLogSizeMB <= 0 {
		return fmt.Errorf("max_log_boyut_mb must be > 0")
	}
	if s.ConsecutiveTriggerCnt < 1 {
		s.ConsecutiveTriggerCnt = 1
	}
	if s.ConsecutiveTriggerCnt > 100 {
		return fmt.Errorf("ardisik_tetik_sayi must be <= 100")
	}
	if s.Port == "" {
		s.Port = "8090"
	}
	portNum, portErr := strconv.Atoi(s.Port)
	if portErr != nil || portNum < 1 || portNum > 65535 {
		return fmt.Errorf("invalid TCP port: %s", s.Port)
	}
	if len(s.Whitelist) > 500 || len(s.CustomRules) > 500 {
		return fmt.Errorf("too many whitelist entries or custom rules")
	}
	for _, rule := range s.CustomRules {
		if strings.TrimSpace(rule.ProcessName) == "" || rule.MaxRamMB < 0 || rule.MaxCpuPct < 0 || rule.MaxCpuPct > 100 {
			return fmt.Errorf("invalid custom rule")
		}
	}
	return nil
}

func loadSettings(firstSetup bool) {
	mu.Lock()
	defer mu.Unlock()

	currentSettings = defaultSettings()
	data, err := os.ReadFile(configFilePath)
	if err != nil {
		calibrateForHardware(&currentSettings)
		saveSettingsUnlocked()
		return
	}
	err = json.Unmarshal(data, &currentSettings)
	if err == nil {
		err = validateSettings(&currentSettings)
	}
	if err != nil {
		_ = os.Rename(configFilePath, configFilePath+".bad") // keep the user's file
		currentSettings = defaultSettings()
		calibrateForHardware(&currentSettings)
		saveSettingsUnlocked()
		return
	}
	if currentSettings.Port == "" {
		currentSettings.Port = "8090"
	}
	if currentSettings.MonitorIntervalSec < 1 {
		currentSettings.MonitorIntervalSec = 1
	}
	if currentSettings.WatchdogRamMB <= 0 {
		currentSettings.WatchdogRamMB = 1800
	}
	if currentSettings.WatchdogCpuSec <= 0 {
		currentSettings.WatchdogCpuSec = 15
	}
	if currentSettings.MaxLogSizeMB <= 0 {
		currentSettings.MaxLogSizeMB = 2.0
	}
	if firstSetup && currentSettings.AutoCalibration {
		calibrateForHardware(&currentSettings)
	}
}

func saveSettingsUnlocked() {
	data, err := json.MarshalIndent(currentSettings, "", "  ")
	if err != nil {
		return
	}
	tmpPath := configFilePath + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0644); err == nil {
		_ = os.Rename(tmpPath, configFilePath)
	}
}

func rotateLogIfNeeded() {
	mu.RLock()
	maxBytes := int64(currentSettings.MaxLogSizeMB * 1024 * 1024)
	mu.RUnlock()
	if maxBytes <= 0 {
		return
	}
	info, err := os.Stat(logFilePath)
	if err == nil && info.Size() >= maxBytes {
		_ = os.Rename(logFilePath, logFilePath+".old")
	}
}

func writeLog(kind, message string) {
	rotateLogIfNeeded()
	line := fmt.Sprintf("[%s] [%s] %s", time.Now().Format("15:04:05"), kind, message)
	if f, err := os.OpenFile(logFilePath, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644); err == nil {
		_, _ = f.WriteString(line + "\n")
		_ = f.Close()
	}

	mu.Lock()
	if len(currentStatus.RecentLogs) >= 80 {
		copy(currentStatus.RecentLogs[1:], currentStatus.RecentLogs[:79])
		currentStatus.RecentLogs[0] = line
	} else {
		currentStatus.RecentLogs = append([]string{line}, currentStatus.RecentLogs...)
	}
	mu.Unlock()
}

// ============================================================================
// NAME MATCHING HELPERS
// ============================================================================

func normalizeProcName(name string) string {
	k := strings.ToLower(strings.TrimSpace(name))
	return strings.TrimSuffix(k, ".exe")
}

func inExactList(name string, list []string) bool {
	norm := normalizeProcName(name)
	if norm == "" {
		return false
	}
	for _, x := range list {
		if norm == normalizeProcName(x) {
			return true
		}
	}
	return false
}

func findCustomRule(name string, rules []CustomRule) *CustomRule {
	norm := normalizeProcName(name)
	if norm == "" {
		return nil
	}
	for i := range rules {
		if norm == normalizeProcName(rules[i].ProcessName) {
			return &rules[i]
		}
	}
	return nil
}

func isProtected(name string, pid int, whitelist []string) bool {
	if pid <= 4 || pid == selfPID {
		return true
	}
	if inExactList(name, systemCriticalProcesses) {
		return true
	}
	if inExactList(name, whitelist) {
		return true
	}
	return false
}

// ============================================================================
// SMART OPTIMIZATION ENGINE
// ============================================================================

type pendingAction struct {
	kind       string
	pid        int
	name       string
	ramMB      float64
	cpuPct     float64
	diskMBs    float64
	reason     string
	active     bool
	isGame     bool
	rule       *CustomRule
	gameClamp  bool
	affEnabled bool
}

func runCycle() {
	cycleMu.Lock()
	defer cycleMu.Unlock()
	mu.RLock()
	mode := currentSettings.Mode
	mu.RUnlock()
	if lastMode == "enforce" && mode == "observe" {
		restoreAllLocked()
	}
	lastMode = mode

	procs, totalRam, usedRam, sysCpu, totalDiskMBs := readSystemAndProcesses()
	if len(procs) == 0 {
		return
	}

	var disks []DiskInfo
	mu.RLock()
	needDiskRead := len(cachedDisks) == 0 || time.Since(lastDiskRead) >= 20*time.Second
	needTempRead := time.Since(lastTempRead) >= 60*time.Second
	mu.RUnlock()
	if needTempRead {
		mu.Lock()
		lastTempRead = time.Now() // set before starting so probes never pile up
		mu.Unlock()
		go func() {
			cT, rT, dT, src := readHardwareTemps()
			mu.Lock()
			cachedCpuTempC = cT
			cachedRamTempC = rT
			cachedDiskTempC = dT
			cachedTempSource = src
			mu.Unlock()
		}()
	}
	if needDiskRead {
		disks = readDiskStatus()
		mu.Lock()
		cachedDisks = disks
		lastDiskRead = time.Now()
		mu.Unlock()
	} else {
		mu.RLock()
		disks = cachedDisks
		mu.RUnlock()
	}

	activeWin, fullscreen, activePID := getActiveWindowStatus()

	// Build focus family (active PID, its parent, children, and same exe name)
	focusPIDs := make(map[int]bool)
	if activePID > 4 {
		focusPIDs[activePID] = true
		var activeExe string
		var activeParent int
		for _, p := range procs {
			if p.PID == activePID {
				activeExe = normalizeProcName(p.Name)
				activeParent = p.ParentPID
				break
			}
		}
		if activeParent > 4 {
			focusPIDs[activeParent] = true
		}
		for _, p := range procs {
			if (p.ParentPID == activePID && activeExe != "explorer") || (activeExe != "" && normalizeProcName(p.Name) == activeExe) {
				focusPIDs[p.PID] = true
			}
		}
	}

	mu.Lock()
	cfg := currentSettings
	intervalSec := cfg.MonitorIntervalSec
	if intervalSec < 1 {
		intervalSec = 1
	}
	isFirstCycle := firstRun
	firstRun = false

	ramPct := 0.0
	if totalRam > 0 {
		ramPct = (usedRam / totalRam) * 100.0
	}

	gameModeActive := false
	if cfg.GameModeProtect && activePID > 4 {
		for _, p := range procs {
			if p.PID == activePID && !isProtected(p.Name, p.PID, cfg.Whitelist) {
				if fullscreen || inExactList(p.Name, knownGamesAndHeavyEngines) || (p.CpuPct >= 35.0 && p.RamMB >= 400.0) {
					gameModeActive = true
				}
				break
			}
		}
	}

	prevPlan := activePowerPlan
	selfRam := readSelfRamMB()
	activePIDSet := make(map[int]bool, len(procs))
	var actions []pendingAction
	var logQueue [][2]string

	batNow := readBatteryStatus()
	onBattery := batNow.Available && !batNow.ACOnline
	quietNow := isQuietHour(cfg)

	effectiveCpuThresh := cfg.CpuThresholdPct
	if gameModeActive && effectiveCpuThresh > 25 {
		effectiveCpuThresh = 25
	}
	if cfg.BatteryAutoMode && onBattery && effectiveCpuThresh > 30 {
		effectiveCpuThresh = 30
	}
	sysRamExceeded := cfg.RamThresholdPct > 0 && ramPct >= cfg.RamThresholdPct
	observeWouldHit := 0

	for i := range procs {
		p := &procs[i]
		activePIDSet[p.PID] = true
		p.ActiveFocus = focusPIDs[p.PID]
		p.GameDetected = p.ActiveFocus && gameModeActive

		rule := findCustomRule(p.Name, cfg.CustomRules)
		p.HasCustomRule = rule != nil

		// A process that was whitelisted after we changed it gets its settings back
		if ((rule != nil && rule.Action == "ignore") || isProtected(p.Name, p.PID, cfg.Whitelist)) &&
			(cpuThrottledPIDs[p.PID] != "" || affinityPIDs[p.PID] || lowIOPIDs[p.PID] || boostedPIDs[p.PID]) {
			actions = append(actions, pendingAction{kind: "release", pid: p.PID, name: p.Name})
		}

		if rule != nil && rule.Action == "ignore" {
			p.Protected = true
			p.Status = "Protected (Rule)"
			continue
		}

		p.Protected = isProtected(p.Name, p.PID, cfg.Whitelist)
		if p.Protected {
			p.Status = "Protected"
			continue
		}

		// Record known PID before any continue
		wasKnown := knownPIDs[p.PID]
		newlyOpened := !isFirstCycle && !wasKnown
		p.IsNew = newlyOpened
		knownPIDs[p.PID] = true

		if p.GameDetected {
			p.Protected = true
			p.Status = "Game Boost (Active)"
			if cfg.Mode == "enforce" && cpuThrottledPIDs[p.PID] == "CPU" {
				actions = append(actions, pendingAction{kind: "cpu_restore", pid: p.PID, name: p.Name, affEnabled: affinityPIDs[p.PID]})
			}
			if cfg.Mode == "enforce" && lowIOPIDs[p.PID] && !manualIOPIDs[p.PID] {
				actions = append(actions, pendingAction{kind: "disk_restore", pid: p.PID, name: p.Name})
			}
			if cfg.Mode == "enforce" && !boostedPIDs[p.PID] {
				actions = append(actions, pendingAction{kind: "boost_on", pid: p.PID, name: p.Name})
			}
			continue
		} else if boostedPIDs[p.PID] {
			actions = append(actions, pendingAction{kind: "boost_off", pid: p.PID, name: p.Name})
		}

		isBrowser := cfg.BrowserOptimize && inExactList(p.Name, browserAndElectron)
		procCpuThresh := effectiveCpuThresh
		procRamThresh := cfg.MaxProcessRamMB
		if rule != nil {
			if rule.MaxCpuPct > 0 {
				procCpuThresh = rule.MaxCpuPct
			}
			if rule.MaxRamMB > 0 {
				procRamThresh = rule.MaxRamMB
			}
		}

		if !p.ActiveFocus && activePID > 4 {
			if cfg.ThrottleBackground && !isBrowser {
				procCpuThresh *= 0.80
				procRamThresh *= 0.80
			}
			if isBrowser && procRamThresh < 450 {
				procRamThresh = 450
			}
		}

		sample := prevSamples[p.PID]
		if p.CpuPct >= procCpuThresh {
			sample.highCount++
		} else {
			sample.highCount = 0
		}

		if p.CpuPct >= 85.0 {
			sample.criticalCpuSec += intervalSec
		} else {
			sample.criticalCpuSec = 0
		}

		if sample.prevRamMB > 0 && (p.RamMB-sample.prevRamMB) > 25.0 {
			sample.growthCounter++
		} else if p.RamMB <= sample.prevRamMB {
			sample.growthCounter = 0
		}
		sample.prevRamMB = p.RamMB

		ruleExceeded := rule != nil && rule.Action == "kill_on_exceed" &&
			((rule.MaxRamMB > 0 && p.RamMB >= rule.MaxRamMB) || (rule.MaxCpuPct > 0 && p.CpuPct >= rule.MaxCpuPct))
		if ruleExceeded {
			sample.ruleExceedCount++
		} else {
			sample.ruleExceedCount = 0
		}
		prevSamples[p.PID] = sample

		if cfg.Mode == "enforce" {
			triggerCount := cfg.ConsecutiveTriggerCnt
			if triggerCount < 1 {
				triggerCount = 1
			}
			if rule != nil && rule.Action == "kill_on_exceed" && sample.ruleExceedCount >= 3 {
				actions = append(actions, pendingAction{kind: "rule_kill", pid: p.PID, name: p.Name})
				continue
			}

			if cfg.WatchdogEnabled {
				ramLeak := sample.growthCounter >= 6 && p.RamMB >= (cfg.WatchdogRamMB*0.6)
				ramCrit := p.RamMB >= cfg.WatchdogRamMB
				cpuCrit := sample.criticalCpuSec >= cfg.WatchdogCpuSec

				if ramCrit || cpuCrit || ramLeak {
					reason := "High RAM"
					if cpuCrit {
						reason = "Stuck CPU"
					} else if ramLeak {
						reason = "Memory Leak"
					}
					if watchdogAlertPIDs[p.PID] == "" {
						watchdogAlertPIDs[p.PID] = reason
						logQueue = append(logQueue, [2]string{"WATCHDOG", fmt.Sprintf("%s (PID %d) flagged: %s (%.1f MB, %.1f%% CPU).", p.Name, p.PID, reason, p.RamMB, p.CpuPct)})
					}
					if cfg.WatchdogAutoKill && !p.ActiveFocus && !quietNow {
						actions = append(actions, pendingAction{kind: "wd_kill", pid: p.PID, name: p.Name, reason: reason})
						continue
					} else if time.Since(sample.lastWatchdogTrim) >= 15*time.Second {
						sample.lastWatchdogTrim = time.Now()
						prevSamples[p.PID] = sample
						actions = append(actions, pendingAction{kind: "wd_trim", pid: p.PID, name: p.Name, ramMB: p.RamMB})
					}
				} else {
					delete(watchdogAlertPIDs, p.PID)
				}
			}

			diskExceeded := cfg.DiskIoOptimize && !p.ActiveFocus && (p.DiskMBs >= cfg.DiskIoThresholdMBs || (gameModeActive && p.DiskMBs >= 1.5))
			ruleDisk := rule != nil && rule.LowDiskIO
			if (diskExceeded || ruleDisk) && !lowIOPIDs[p.PID] {
				actions = append(actions, pendingAction{kind: "disk_low", pid: p.PID, name: p.Name, diskMBs: p.DiskMBs})
			} else if cfg.AutoRestore && lowIOPIDs[p.PID] && !manualIOPIDs[p.PID] && !ruleDisk && (p.ActiveFocus || (!gameModeActive && p.DiskMBs < cfg.DiskIoThresholdMBs*0.3)) {
				actions = append(actions, pendingAction{kind: "disk_restore", pid: p.PID, name: p.Name})
			}

			if rule != nil && rule.EcoCore && !affinityPIDs[p.PID] {
				actions = append(actions, pendingAction{kind: "aff_low", pid: p.PID, name: p.Name})
			}

			allowRam := rule == nil || rule.Action == "" || rule.Action == "both" || rule.Action == "trim_only"
			allowCpu := rule == nil || rule.Action == "" || rule.Action == "both" || rule.Action == "throttle_only"

			// Auto-restore OUTSIDE MinOptimizeRamMB check
			if cfg.AutoRestore && cpuThrottledPIDs[p.PID] == "CPU" && (p.ActiveFocus || (!gameModeActive && p.CpuPct < procCpuThresh*0.5)) {
				restoreAff := affinityPIDs[p.PID] && (rule == nil || !rule.EcoCore)
				actions = append(actions, pendingAction{kind: "cpu_restore", pid: p.PID, name: p.Name, affEnabled: restoreAff})
			}

			if p.RamMB >= cfg.MinOptimizeRamMB {
				if allowRam && newlyOpened && cfg.TrimNewProcess && !gameModeActive {
					actions = append(actions, pendingAction{kind: "new_trim", pid: p.PID, name: p.Name, ramMB: p.RamMB})
				}

				gameBgClamp := gameModeActive && !p.ActiveFocus && !isBrowser && (p.CpuPct >= 15.0 || p.RamMB >= 250.0)
				if allowCpu && !p.ActiveFocus && (sample.highCount >= triggerCount || gameBgClamp) && cpuThrottledPIDs[p.PID] == "" {
					actions = append(actions, pendingAction{
						kind:       "cpu_low",
						pid:        p.PID,
						name:       p.Name,
						cpuPct:     p.CpuPct,
						gameClamp:  gameBgClamp,
						affEnabled: cfg.CpuAffinityEnabled,
					})
				}

				if allowRam && p.RamMB >= procRamThresh && !ramTrimmedPIDs[p.PID] && !p.ActiveFocus {
					actions = append(actions, pendingAction{kind: "ram_trim", pid: p.PID, name: p.Name, ramMB: p.RamMB})
				}
			}
		} else {
			if (p.RamMB >= procRamThresh || p.CpuPct >= procCpuThresh) && !p.ActiveFocus {
				observeWouldHit++
			}
		}

		p.AffinityEco = affinityPIDs[p.PID]
		p.LowIO = lowIOPIDs[p.PID]
		p.WatchdogAlert = watchdogAlertPIDs[p.PID] != ""

		var labels []string
		if cpuThrottledPIDs[p.PID] != "" {
			labels = append(labels, cpuThrottledPIDs[p.PID])
		}
		if ramTrimmedPIDs[p.PID] {
			labels = append(labels, "RAM")
		}
		if p.AffinityEco {
			labels = append(labels, "EcoCore")
		}
		if p.LowIO {
			labels = append(labels, "LowIO")
		}

		if len(labels) > 0 {
			p.Status = "Throttled (" + strings.Join(labels, "+") + ")"
		} else if p.WatchdogAlert {
			p.Status = "Watchdog (" + watchdogAlertPIDs[p.PID] + ")"
		} else {
			p.Status = "Normal"
		}
	}

	// Clean closed PIDs using activePIDSet
	for pid := range knownPIDs {
		if !activePIDSet[pid] {
			delete(knownPIDs, pid)
			delete(cpuThrottledPIDs, pid)
			delete(ramTrimmedPIDs, pid)
			delete(affinityPIDs, pid)
			delete(lowIOPIDs, pid)
			delete(manualIOPIDs, pid)
			delete(boostedPIDs, pid)
			delete(watchdogAlertPIDs, pid)
			delete(origStates, pid)
		}
	}
	for pid := range prevSamples {
		if !activePIDSet[pid] {
			delete(prevSamples, pid)
		}
	}

	periodDue := cfg.BatchPeriodSec > 0 && time.Since(lastBatchTrim) >= time.Duration(cfg.BatchPeriodSec)*time.Second
	doBatchTrim := cfg.Mode == "enforce" && !gameModeActive && !quietNow && !(cfg.BatteryAutoMode && onBattery && !sysRamExceeded) && (periodDue || (sysRamExceeded && time.Since(lastBatchTrim) >= 5*time.Second))
	if doBatchTrim {
		lastBatchTrim = time.Now()
	}

	doTempClean := cfg.Mode == "enforce" && cfg.AutoTempClean && !onBattery && !quietNow && time.Since(lastTempClean) >= 60*time.Minute
	if doTempClean {
		lastTempClean = time.Now()
	}

	doSelfFree := time.Since(lastMemoryFree) >= 30*time.Second
	if doSelfFree {
		lastMemoryFree = time.Now()
	}

	mu.Unlock()

	// Execute heavy syscalls outside lock
	if cfg.Mode == "enforce" {
		setTimerResolution(gameModeActive)
	} else {
		setTimerResolution(false)
	}
	wantHighPerf := cfg.Mode == "enforce" && cfg.AutoGamePowerPlan && gameModeActive
	if wantHighPerf && prevPlan != "High Performance" && time.Since(lastPowerFail) >= 5*time.Minute {
		if guid := getActivePowerPlanGUID(); guid != "" && guid != highPerfGUID {
			originalPowerGUID = guid
		}
		if setPowerPlanGUID(highPerfGUID) == nil {
			mu.Lock()
			activePowerPlan = "High Performance"
			mu.Unlock()
			logQueue = append(logQueue, [2]string{"POWER", "Game/Heavy workload detected -> High Performance power plan enabled."})
		} else {
			lastPowerFail = time.Now() // many laptops do not have this plan
		}
	} else if !wantHighPerf && prevPlan == "High Performance" {
		if setPowerPlanGUID(originalPowerGUID) == nil {
			mu.Lock()
			activePowerPlan = "Balanced"
			mu.Unlock()
			logQueue = append(logQueue, [2]string{"POWER", "Workload normalized -> Original power plan restored."})
		}
	}

	trimmedThisRound := 0
	for _, act := range actions {
		switch act.kind {
		case "boost_on":
			saveOriginalState(act.pid)
			if hasOriginalPriority(act.pid) && setProcessPriorityLevel(act.pid, aboveNormalPriorityClass) == nil {
				mu.Lock()
				boostedPIDs[act.pid] = true
				mu.Unlock()
				logQueue = append(logQueue, [2]string{"GAME-BOOST", fmt.Sprintf("%s (PID %d) boosted to AboveNormal priority.", act.name, act.pid)})
			}
		case "release":
			restoreOriginalPriority(act.pid)
			restoreOriginalAffinity(act.pid)
			_ = restoreOriginalDiskIO(act.pid)
			mu.Lock()
			delete(cpuThrottledPIDs, act.pid)
			delete(affinityPIDs, act.pid)
			delete(lowIOPIDs, act.pid)
			delete(manualIOPIDs, act.pid)
			delete(boostedPIDs, act.pid)
			delete(origStates, act.pid)
			mu.Unlock()
			logQueue = append(logQueue, [2]string{"RESTORE", fmt.Sprintf("%s (PID %d) is now protected, restored.", act.name, act.pid)})
		case "boost_off":
			restoreOriginalPriority(act.pid)
			mu.Lock()
			delete(boostedPIDs, act.pid)
			mu.Unlock()
		case "rule_kill":
			if terminateProcess(act.pid) == nil {
				logQueue = append(logQueue, [2]string{"RULE-KILL", fmt.Sprintf("%s (PID %d) terminated by custom rule.", act.name, act.pid)})
			}
		case "wd_kill":
			if terminateProcess(act.pid) == nil {
				logQueue = append(logQueue, [2]string{"WD-KILL", fmt.Sprintf("%s (PID %d) terminated by Watchdog (%s).", act.name, act.pid, act.reason)})
			}
		case "wd_trim":
			if gain := trimProcessRamWithGain(act.pid, act.ramMB); gain > 0 {
				trimmedThisRound++
				mu.Lock()
				totalTrimCount++
				totalReclaimedMB += gain
				mu.Unlock()
			}
		case "disk_low":
			saveOriginalState(act.pid)
			if hasOriginalDiskIO(act.pid) && setProcessDiskIO(act.pid, true) == nil {
				mu.Lock()
				lowIOPIDs[act.pid] = true
				mu.Unlock()
				logQueue = append(logQueue, [2]string{"DISK-OPT", fmt.Sprintf("%s (PID %d) Disk %.1f MB/s -> I/O priority lowered.", act.name, act.pid, act.diskMBs)})
			}
		case "disk_restore":
			if restoreOriginalDiskIO(act.pid) == nil {
				mu.Lock()
				delete(lowIOPIDs, act.pid)
				mu.Unlock()
			}
		case "aff_low":
			saveOriginalState(act.pid)
			if setProcessAffinity(act.pid, true) == nil {
				mu.Lock()
				affinityPIDs[act.pid] = true
				mu.Unlock()
			}
		case "cpu_low":
			saveOriginalState(act.pid)
			if hasOriginalPriority(act.pid) && setProcessPriority(act.pid, true) == nil {
				affNote := ""
				if act.affEnabled && setProcessAffinity(act.pid, true) == nil {
					mu.Lock()
					affinityPIDs[act.pid] = true
					mu.Unlock()
					affNote = "+Core"
				}
				mu.Lock()
				cpuThrottledPIDs[act.pid] = "CPU"
				mu.Unlock()
				if !act.gameClamp {
					logQueue = append(logQueue, [2]string{"CPU-OPT", fmt.Sprintf("%s (PID %d) %.1f%% CPU -> throttled%s.", act.name, act.pid, act.cpuPct, affNote)})
				}
			}
		case "cpu_restore":
			restoreOriginalPriority(act.pid)
			if act.affEnabled {
				restoreOriginalAffinity(act.pid)
			}
			mu.Lock()
			delete(cpuThrottledPIDs, act.pid)
			if act.affEnabled {
				delete(affinityPIDs, act.pid)
			}
			mu.Unlock()
			logQueue = append(logQueue, [2]string{"RESTORE", fmt.Sprintf("%s (PID %d) restored.", act.name, act.pid)})
		case "new_trim":
			if gain := trimProcessRamWithGain(act.pid, act.ramMB); gain > 0 {
				trimmedThisRound++
				mu.Lock()
				totalTrimCount++
				totalReclaimedMB += gain
				mu.Unlock()
				logQueue = append(logQueue, [2]string{"NEW-OPT", fmt.Sprintf("New %s (PID %d, %.1f MB) trimmed (-%.1f MB).", act.name, act.pid, act.ramMB, gain)})
			}
		case "ram_trim":
			if gain := trimProcessRamWithGain(act.pid, act.ramMB); gain > 0 {
				trimmedThisRound++
				mu.Lock()
				totalTrimCount++
				totalReclaimedMB += gain
				ramTrimmedPIDs[act.pid] = true
				mu.Unlock()
				logQueue = append(logQueue, [2]string{"RAM-OPT", fmt.Sprintf("%s (PID %d, %.1f MB) trimmed (-%.1f MB).", act.name, act.pid, act.ramMB, gain)})
			}
		}
	}

	if doBatchTrim {
		count, reclaimed := trimAllEligible(false)
		trimmedThisRound += count
		if count > 0 {
			logQueue = append(logQueue, [2]string{"AUTO-OPT", fmt.Sprintf("%d processes trimmed, %.1f MB reclaimed (RAM %.1f%%).", count, reclaimed, ramPct)})
		}
	}

	if doTempClean {
		cleaned := cleanTempFiles()
		if cleaned > 0 {
			mu.Lock()
			totalDiskCleanedMB += cleaned
			mu.Unlock()
			logQueue = append(logQueue, [2]string{"DISK-CLEAN", fmt.Sprintf("Auto temp cleanup freed %.1f MB.", cleaned)})
		}
	}

	if doSelfFree {
		_ = trimProcessRam(selfPID)
		debug.FreeOSMemory()
	}

	sort.Slice(procs, func(i, j int) bool {
		iAct := procs[i].GameDetected || strings.HasPrefix(procs[i].Status, "Throttled") || procs[i].WatchdogAlert
		jAct := procs[j].GameDetected || strings.HasPrefix(procs[j].Status, "Throttled") || procs[j].WatchdogAlert
		if iAct != jAct {
			return iAct
		}
		if procs[i].RamMB != procs[j].RamMB {
			return procs[i].RamMB > procs[j].RamMB
		}
		if procs[i].CpuPct != procs[j].CpuPct {
			return procs[i].CpuPct > procs[j].CpuPct
		}
		return procs[i].PID < procs[j].PID
	})

	pt := HistoryPoint{
		Time: time.Now().Format("15:04:05"),
		Ram:  ramPct,
		Cpu:  sysCpu,
		Disk: totalDiskMBs,
	}

	mu.Lock()
	if len(historySeries) >= 40 {
		copy(historySeries, historySeries[1:])
		historySeries[39] = pt
	} else {
		historySeries = append(historySeries, pt)
	}

	throttledCount := len(cpuThrottledPIDs)
	for pid := range ramTrimmedPIDs {
		if cpuThrottledPIDs[pid] == "" {
			throttledCount++
		}
	}

	currentStatus.Time = pt.Time
	currentStatus.SystemUptime = getSystemUptime()
	currentStatus.ProcessCount = len(procs)
	currentStatus.OS = runtime.GOOS + "/" + runtime.GOARCH
	currentStatus.CoreCount = runtime.NumCPU()
	currentStatus.ActiveWindow = activeWin
	currentStatus.ActivePID = activePID
	currentStatus.FullscreenActive = fullscreen
	currentStatus.GameModeActive = gameModeActive
	currentStatus.PowerPlan = activePowerPlan
	currentStatus.TotalRamMB = totalRam
	currentStatus.UsedRamMB = usedRam
	currentStatus.RamPct = ramPct
	currentStatus.CpuPct = sysCpu
	currentStatus.TotalDiskMBs = totalDiskMBs
	currentStatus.Disks = disks
	currentStatus.SelfRamMB = selfRam
	currentStatus.ThrottledCount = throttledCount
	currentStatus.TrimCount = totalTrimCount
	currentStatus.ReclaimedRamMB = totalReclaimedMB
	currentStatus.CleanedDiskMB = totalDiskCleanedMB
	currentStatus.WatchdogAlertCnt = len(watchdogAlertPIDs)
	currentStatus.ObserveWouldHit = observeWouldHit
	currentStatus.CpuTempC = cachedCpuTempC
	currentStatus.RamTempC = cachedRamTempC
	currentStatus.DiskTempC = cachedDiskTempC
	currentStatus.TempSource = cachedTempSource
	currentStatus.Battery = batNow
	shouldAlert := cfg.TrayAlertsEnabled && time.Since(lastTrayAlert) >= 2*time.Minute && (ramPct >= 90.0 || len(watchdogAlertPIDs) > 0)
	alertMsg := ""
	if shouldAlert {
		lastTrayAlert = time.Now()
		if len(watchdogAlertPIDs) > 0 {
			alertMsg = fmt.Sprintf("Watchdog flagged %d process(es). RAM: %.1f%%", len(watchdogAlertPIDs), ramPct)
		} else {
			alertMsg = fmt.Sprintf("High system RAM usage: %.1f%%", ramPct)
		}
	}
	currentStatus.Settings = cfg
	currentStatus.Processes = procs
	currentStatus.History = append(currentStatus.History[:0], historySeries...)
	mu.Unlock()

	if alertMsg != "" {
		go showTrayBalloon("TrimCore Alert", alertMsg)
	}
	for _, l := range logQueue {
		writeLog(l[0], l[1])
	}
}

func trimAllEligible(includeStandby bool) (int, float64) {
	mu.RLock()
	list := append([]ProcessInfo(nil), currentStatus.Processes...)
	wl := append([]string(nil), currentSettings.Whitelist...)
	rules := append([]CustomRule(nil), currentSettings.CustomRules...)
	minRam := currentSettings.MinOptimizeRamMB
	gameMode := currentStatus.GameModeActive
	mu.RUnlock()

	if gameMode {
		return 0, 0
	}

	count := 0
	totalGain := 0.0
	for _, p := range list {
		if p.Protected || p.ActiveFocus || isProtected(p.Name, p.PID, wl) || p.RamMB < minRam {
			continue
		}
		rule := findCustomRule(p.Name, rules)
		if rule != nil && (rule.Action == "ignore" || rule.Action == "throttle_only" || rule.Action == "kill_on_exceed") {
			continue
		}
		gain := trimProcessRamWithGain(p.PID, p.RamMB)
		if gain > 0 {
			count++
			totalGain += gain
		}
	}
	if count > 0 {
		mu.Lock()
		totalTrimCount += count
		totalReclaimedMB += totalGain
		mu.Unlock()
	}
	if includeStandby {
		_ = trimStandbyMemory()
	}
	_ = trimProcessRam(selfPID)
	debug.FreeOSMemory()
	return count, totalGain
}

func restoreAllProcesses() int {
	cycleMu.Lock()
	defer cycleMu.Unlock()
	return restoreAllLocked()
}

// restoreAllLocked must be called while holding cycleMu.
func restoreAllLocked() int {
	mu.Lock()
	pids := make(map[int]bool)
	for pid := range cpuThrottledPIDs {
		pids[pid] = true
	}
	for pid := range affinityPIDs {
		pids[pid] = true
	}
	for pid := range lowIOPIDs {
		pids[pid] = true
	}
	for pid := range boostedPIDs {
		pids[pid] = true
	}
	for pid := range origStates {
		pids[pid] = true
	}
	mu.Unlock()

	for pid := range pids {
		restoreOriginalPriority(pid)
		restoreOriginalAffinity(pid)
		restoreOriginalDiskIO(pid)
	}
	setTimerResolution(false)
	mu.RLock()
	changedPlan := activePowerPlan == "High Performance"
	mu.RUnlock()
	if changedPlan { // do not overwrite a plan we never changed
		_ = setPowerPlanGUID(originalPowerGUID)
	}

	mu.Lock()
	cpuThrottledPIDs = make(map[int]string)
	ramTrimmedPIDs = make(map[int]bool)
	affinityPIDs = make(map[int]bool)
	lowIOPIDs = make(map[int]bool)
	manualIOPIDs = make(map[int]bool)
	boostedPIDs = make(map[int]bool)
	watchdogAlertPIDs = make(map[int]string)
	origStates = make(map[int]origProcState)
	activePowerPlan = "Balanced"
	mu.Unlock()
	return len(pids)
}

// ============================================================================
// NATIVE OS AND DISK OPERATIONS
// ============================================================================

func readProcessRamMB(pid int) float64 {
	h, _, _ := procOpenProcess.Call(processQueryLimitedInformation|processVmRead, 0, uintptr(pid))
	if h != 0 {
		defer procCloseHandle.Call(h)
		var pmc processMemoryCounters
		pmc.cb = uint32(unsafe.Sizeof(pmc))
		if r, _, _ := procGetProcessMemoryInfo.Call(h, uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.cb)); r != 0 {
			return float64(pmc.workingSetSize) / 1024.0 / 1024.0
		}
	}
	return -1
}

func readSelfRamMB() float64 {
	if mb := readProcessRamMB(selfPID); mb > 0 {
		return mb
	}
	var mem runtime.MemStats
	runtime.ReadMemStats(&mem)
	return float64(mem.Sys) / 1024.0 / 1024.0
}

func readDiskStatus() []DiskInfo {
	var res []DiskInfo
	mask, _, _ := procGetLogicalDrives.Call()
	for i := 0; i < 26; i++ {
		if (mask & (1 << uint(i))) != 0 {
			drv := fmt.Sprintf("%c:\\", 'A'+i)
			ptr, _ := syscall.UTF16PtrFromString(drv)
			var freeBytes, totalBytes, totalFree uint64
			r, _, _ := procGetDiskFreeSpaceExW.Call(uintptr(unsafe.Pointer(ptr)), uintptr(unsafe.Pointer(&freeBytes)), uintptr(unsafe.Pointer(&totalBytes)), uintptr(unsafe.Pointer(&totalFree)))
			if r != 0 && totalBytes > 0 {
				totGB := float64(totalBytes) / 1024.0 / 1024.0 / 1024.0
				freeGB := float64(freeBytes) / 1024.0 / 1024.0 / 1024.0
				pct := ((totGB - freeGB) / totGB) * 100.0
				res = append(res, DiskInfo{
					Drive:    fmt.Sprintf("%c:", 'A'+i),
					TotalGB:  totGB,
					FreeGB:   freeGB,
					UsagePct: pct,
				})
			}
		}
	}
	return res
}

func cleanTempFiles() float64 {
	var deletedBytes int64
	roots := []string{os.TempDir()}
	if winDir := os.Getenv("WINDIR"); winDir != "" {
		roots = append(roots, filepath.Join(winDir, "Temp"))
	}

	cutoff := time.Now().Add(-24 * time.Hour)
	for _, root := range roots {
		_ = filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
			if err != nil || info == nil || info.IsDir() {
				return nil
			}
			if info.ModTime().After(cutoff) {
				return nil
			}
			sz := info.Size()
			if os.Remove(path) == nil {
				deletedBytes += sz
			}
			return nil
		})
	}
	return float64(deletedBytes) / 1024.0 / 1024.0
}

func enablePrivilege(name string) bool {
	var hToken uintptr
	hProc, _, _ := procGetCurrentProcess.Call()
	r, _, _ := procOpenProcessToken.Call(hProc, tokenAdjustPrivileges|tokenQuery, uintptr(unsafe.Pointer(&hToken)))
	if r == 0 || hToken == 0 {
		return false
	}
	defer procCloseHandle.Call(hToken)

	var l luid
	pName, _ := syscall.UTF16PtrFromString(name)
	r, _, _ = procLookupPrivilegeValueW.Call(0, uintptr(unsafe.Pointer(pName)), uintptr(unsafe.Pointer(&l)))
	if r == 0 {
		return false
	}

	tp := tokenPrivileges{
		PrivilegeCount: 1,
		Luid:           l,
		Attributes:     sePrivilegeEnabled,
	}
	r, _, _ = procAdjustTokenPrivileges.Call(hToken, 0, uintptr(unsafe.Pointer(&tp)), unsafe.Sizeof(tp), 0, 0)
	return r != 0
}

func trimStandbyMemory() bool {
	if !enablePrivilege("SeProfileSingleProcessPrivilege") {
		return false
	}
	var cmdModified uint32 = 3
	var cmdStandby uint32 = 4
	r1, _, _ := procNtSetSystemInformation.Call(80, uintptr(unsafe.Pointer(&cmdModified)), unsafe.Sizeof(cmdModified))
	r2, _, _ := procNtSetSystemInformation.Call(80, uintptr(unsafe.Pointer(&cmdStandby)), unsafe.Sizeof(cmdStandby))
	return r1 == 0 && r2 == 0
}

func setTimerResolution(gameMode bool) {
	timerBoostMu.Lock()
	defer timerBoostMu.Unlock()
	var cur uint32
	if gameMode && !timerBoostActive {
		r, _, _ := procNtSetTimerResolution.Call(10000, 1, uintptr(unsafe.Pointer(&cur)))
		if r == 0 {
			timerBoostActive = true
		}
	} else if !gameMode && timerBoostActive {
		r, _, _ := procNtSetTimerResolution.Call(10000, 0, uintptr(unsafe.Pointer(&cur)))
		if r == 0 {
			timerBoostActive = false
		}
	}
}

var guidRe = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)

func getActivePowerPlanGUID() string {
	out, err := hiddenCmd("powercfg", "/getactivescheme").Output()
	if err != nil {
		return ""
	}
	return guidRe.FindString(string(out))
}

func setPowerPlanGUID(guid string) error {
	if guid == "" {
		return nil
	}
	return hiddenCmd("powercfg", "/setactive", guid).Run()
}

func getActiveWindowStatus() (string, bool, int) {
	hwnd, _, _ := procGetForegroundWindow.Call()
	if hwnd == 0 {
		return "-", false, 0
	}

	var fgPID uint32
	_, _, _ = procGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&fgPID)))

	var rect winRect
	_, _, _ = procGetWindowRect.Call(hwnd, uintptr(unsafe.Pointer(&rect)))

	sw, _, _ := procGetSystemMetrics.Call(0)
	sh, _, _ := procGetSystemMetrics.Call(1)

	w := int(rect.Right - rect.Left)
	h := int(rect.Bottom - rect.Top)
	styleIndex := int32(-16) // GWL_STYLE
	style, _, _ := procGetWindowLongW.Call(hwnd, uintptr(styleIndex))
	fullscreen := sw > 0 && sh > 0 && w >= int(sw) && h >= int(sh) && uint32(style)&wsCaption != wsCaption

	var buf [128]uint16
	_, _, _ = procGetWindowTextW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), 128)
	title := syscall.UTF16ToString(buf[:])
	if title == "" {
		title = "Active Window"
	}
	return title, fullscreen, int(fgPID)
}

func readSystemCpuPct() float64 {
	var idle, kernel, user fileTime
	r, _, _ := procGetSystemTimes.Call(uintptr(unsafe.Pointer(&idle)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user)))
	if r == 0 {
		return 0
	}
	cur := sysCpuTimes{
		idle:   fileTimeToUint64(idle),
		kernel: fileTimeToUint64(kernel),
		user:   fileTimeToUint64(user),
	}
	if !hasPrevSysCpu {
		prevSysCpu = cur
		hasPrevSysCpu = true
		return 0
	}
	dIdle := cur.idle - prevSysCpu.idle
	dKernel := cur.kernel - prevSysCpu.kernel
	dUser := cur.user - prevSysCpu.user
	prevSysCpu = cur

	total := dKernel + dUser
	if total == 0 || dIdle > total {
		return 0
	}
	pct := float64(total-dIdle) * 100.0 / float64(total)
	if pct < 0 {
		return 0
	}
	if pct > 100 {
		return 100
	}
	return pct
}

func readSystemAndProcesses() ([]ProcessInfo, float64, float64, float64, float64) {
	var list []ProcessInfo
	var totalMB, usedMB, totalDiskMBs float64
	now := time.Now()
	cores := float64(runtime.NumCPU())
	sysCpu := readSystemCpuPct()

	var ms memStatusEx
	ms.cbLength = uint32(unsafe.Sizeof(ms))
	if ret, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms))); ret != 0 && ms.ullTotalPhys > 0 {
		totalMB = float64(ms.ullTotalPhys) / 1024.0 / 1024.0
		usedMB = float64(ms.ullTotalPhys-ms.ullAvailPhys) / 1024.0 / 1024.0
	}

	snap, _, _ := procCreateToolhelp32Snapshot.Call(th32csSnapProcess, 0)
	if snap == uintptr(^uintptr(0)) || snap == 0 {
		return list, totalMB, usedMB, sysCpu, 0
	}
	defer procCloseHandle.Call(snap)

	var pe processEntry32
	pe.dwSize = uint32(unsafe.Sizeof(pe))
	if ok, _, _ := procProcess32FirstW.Call(snap, uintptr(unsafe.Pointer(&pe))); ok == 0 {
		return list, totalMB, usedMB, sysCpu, 0
	}

	list = make([]ProcessInfo, 0, 160)

	mu.Lock()
	for {
		pid := int(pe.th32ProcessID)
		if pid > 4 {
			name := syscall.UTF16ToString(pe.szExeFile[:])
			parentPID := int(pe.th32ParentProcessID)
			var ramMB, cpuPct, diskMBs float64
			var exePath, runTime string

			h, _, _ := procOpenProcess.Call(processQueryLimitedInformation|processVmRead, 0, uintptr(pid))
			if h != 0 {
				exePath = getProcessImagePath(h)
				var pmc processMemoryCounters
				pmc.cb = uint32(unsafe.Sizeof(pmc))
				if r, _, _ := procGetProcessMemoryInfo.Call(h, uintptr(unsafe.Pointer(&pmc)), uintptr(pmc.cb)); r != 0 {
					ramMB = float64(pmc.workingSetSize) / 1024.0 / 1024.0
				}

				var ioc ioCounters
				var ioTotal uint64
				if r, _, _ := procGetProcessIoCounters.Call(h, uintptr(unsafe.Pointer(&ioc))); r != 0 {
					ioTotal = ioc.ReadTransferCount + ioc.WriteTransferCount
				}

				var creation, exit, kernel, user fileTime
				if r, _, _ := procGetProcessTimes.Call(h, uintptr(unsafe.Pointer(&creation)), uintptr(unsafe.Pointer(&exit)), uintptr(unsafe.Pointer(&kernel)), uintptr(unsafe.Pointer(&user))); r != 0 {
					cpuSec := fileTimeToSeconds(kernel) + fileTimeToSeconds(user)
					if started := fileTimeToTime(creation); !started.IsZero() {
						runTime = formatElapsed(now.Sub(started))
					}
					sample := prevSamples[pid]
					if !sample.ts.IsZero() {
						elapsed := now.Sub(sample.ts).Seconds()
						if elapsed > 0.1 {
							diff := cpuSec - sample.cpuSec
							if diff > 0 {
								cpuPct = (diff / (elapsed * cores)) * 100.0
								if cpuPct > 100 {
									cpuPct = 100
								}
							}
							if ioTotal >= sample.ioBytes && sample.ioBytes > 0 {
								diskMBs = (float64(ioTotal-sample.ioBytes) / 1024.0 / 1024.0) / elapsed
								totalDiskMBs += diskMBs
							}
						}
					}
					sample.cpuSec = cpuSec
					sample.ioBytes = ioTotal
					sample.ts = now
					prevSamples[pid] = sample
				}
				_, _, _ = procCloseHandle.Call(h)
			}

			list = append(list, ProcessInfo{
				PID:       pid,
				ParentPID: parentPID,
				Name:      name,
				RamMB:     ramMB,
				CpuPct:    cpuPct,
				DiskMBs:   diskMBs,
				ExePath:   exePath,
				RunTime:   runTime,
			})
		}

		pe.dwSize = uint32(unsafe.Sizeof(pe))
		if next, _, _ := procProcess32NextW.Call(snap, uintptr(unsafe.Pointer(&pe))); next == 0 {
			break
		}
	}
	mu.Unlock()

	return list, totalMB, usedMB, sysCpu, totalDiskMBs
}

func saveOriginalState(pid int) {
	mu.RLock()
	st, exists := origStates[pid]
	mu.RUnlock()
	if exists && st.hasPrio && st.hasAff {
		return
	}
	h, _, _ := procOpenProcess.Call(processQueryInformation, 0, uintptr(pid))
	if h == 0 {
		h, _, _ = procOpenProcess.Call(processQueryLimitedInformation, 0, uintptr(pid))
		if h == 0 {
			return
		}
	}
	defer procCloseHandle.Call(h)

	if !st.hasPrio {
		p, _, _ := procGetPriorityClass.Call(h)
		if p != 0 {
			st.priority = uint32(p)
			st.hasPrio = true
		}
	}
	if !st.hasAff {
		var procMask, sysMask uintptr
		r, _, _ := procGetProcessAffinityMask.Call(h, uintptr(unsafe.Pointer(&procMask)), uintptr(unsafe.Pointer(&sysMask)))
		if r != 0 && procMask != 0 {
			st.affinity = procMask
			st.hasAff = true
		}
	}
	if !st.hasDiskIO {
		var ioPrio uint32
		status, _, _ := procNtQueryInformationProcess.Call(h, processIoPriorityInfoClass, uintptr(unsafe.Pointer(&ioPrio)), unsafe.Sizeof(ioPrio), 0)
		if status == 0 {
			st.diskIO = ioPrio
			st.hasDiskIO = true
		}
	}
	mu.Lock()
	origStates[pid] = st
	mu.Unlock()
}

func hasOriginalPriority(pid int) bool {
	mu.RLock()
	st, ok := origStates[pid]
	mu.RUnlock()
	return ok && st.hasPrio && st.priority != 0
}

func hasOriginalDiskIO(pid int) bool {
	mu.RLock()
	st, ok := origStates[pid]
	mu.RUnlock()
	return ok && st.hasDiskIO
}

func restoreOriginalPriority(pid int) {
	mu.RLock()
	st, ok := origStates[pid]
	mu.RUnlock()
	if ok && st.hasPrio && st.priority != 0 {
		_ = setProcessPriorityLevel(pid, uintptr(st.priority))
	}
}

func restoreOriginalAffinity(pid int) {
	mu.RLock()
	st, ok := origStates[pid]
	mu.RUnlock()
	if ok && st.hasAff && st.affinity != 0 {
		_ = setProcessAffinityMaskRaw(pid, st.affinity)
	}
}

func restoreOriginalDiskIO(pid int) error {
	mu.RLock()
	st, ok := origStates[pid]
	mu.RUnlock()
	if !ok || !st.hasDiskIO {
		return fmt.Errorf("original disk I/O priority was not captured")
	}
	return setProcessDiskIOPriority(pid, st.diskIO)
}

func trimProcessRam(pid int) error {
	h, _, err := procOpenProcess.Call(processQueryLimitedInformation|processSetQuota, 0, uintptr(pid))
	if h == 0 {
		return err
	}
	defer procCloseHandle.Call(h)

	ret, _, err2 := procEmptyWorkingSet.Call(h)
	if ret == 0 {
		minMax := ^uintptr(0)
		ret2, _, err3 := procSetProcessWorkingSetSize.Call(h, minMax, minMax)
		if ret2 == 0 {
			if err3 != nil {
				return err3
			}
			return err2
		}
	}
	return nil
}

func trimProcessRamWithGain(pid int, prevMB float64) float64 {
	if prevMB <= 0 {
		prevMB = readProcessRamMB(pid)
	}
	if err := trimProcessRam(pid); err != nil {
		return -1
	}
	afterMB := readProcessRamMB(pid)
	if prevMB > 0 && afterMB >= 0 && prevMB > afterMB {
		return prevMB - afterMB
	}
	return 0
}

func setProcessPriorityLevel(pid int, level uintptr) error {
	h, _, err := procOpenProcess.Call(processSetInformation, 0, uintptr(pid))
	if h == 0 {
		return err
	}
	defer procCloseHandle.Call(h)
	ret, _, err2 := procSetPriorityClass.Call(h, level)
	if ret == 0 {
		return err2
	}
	return nil
}

func setProcessPriority(pid int, lower bool) error {
	if lower {
		return setProcessPriorityLevel(pid, belowNormalPriorityClass)
	}
	return setProcessPriorityLevel(pid, normalPriorityClass)
}

func setProcessDiskIO(pid int, low bool) error {
	prio := uint32(ioPriorityNormal)
	if low {
		prio = ioPriorityVeryLow
	}
	return setProcessDiskIOPriority(pid, prio)
}

func setProcessDiskIOPriority(pid int, prio uint32) error {
	h, _, err := procOpenProcess.Call(processSetInformation, 0, uintptr(pid))
	if h == 0 {
		return err
	}
	defer procCloseHandle.Call(h)
	r, _, _ := procNtSetInformationProcess.Call(h, processIoPriorityInfoClass, uintptr(unsafe.Pointer(&prio)), unsafe.Sizeof(prio))
	if r != 0 {
		return fmt.Errorf("NtSetInformationProcess failed: NTSTATUS 0x%x", r)
	}
	return nil
}

func setProcessAffinityMaskRaw(pid int, mask uintptr) error {
	h, _, err := procOpenProcess.Call(processSetInformation, 0, uintptr(pid))
	if h == 0 {
		return err
	}
	defer procCloseHandle.Call(h)
	r, _, err2 := procSetProcessAffinityMask.Call(h, mask)
	if r == 0 {
		return err2
	}
	return nil
}

func setProcessAffinity(pid int, ecoMode bool) error {
	cores := runtime.NumCPU()
	if cores < 2 {
		return nil
	}
	h, _, err := procOpenProcess.Call(processQueryInformation|processSetInformation, 0, uintptr(pid))
	if h == 0 {
		return err
	}
	defer procCloseHandle.Call(h)

	var procMask, sysMask uintptr
	r, _, err2 := procGetProcessAffinityMask.Call(h, uintptr(unsafe.Pointer(&procMask)), uintptr(unsafe.Pointer(&sysMask)))
	if r == 0 || sysMask == 0 {
		return err2
	}

	targetMask := sysMask
	if ecoMode {
		ecoCount := cores / 4
		if ecoCount < 2 {
			ecoCount = 2
		}
		var mask uintptr
		for i := cores - ecoCount; i < cores; i++ {
			if i >= 0 && i < 64 {
				mask |= (uintptr(1) << uint(i))
			}
		}
		mask &= sysMask
		if mask != 0 {
			targetMask = mask
		}
	}

	r2, _, err3 := procSetProcessAffinityMask.Call(h, targetMask)
	if r2 == 0 {
		return err3
	}
	return nil
}

func terminateProcess(pid int) error {
	if pid <= 4 || pid == selfPID {
		return fmt.Errorf("protected pid")
	}
	h, _, err := procOpenProcess.Call(processTerminate, 0, uintptr(pid))
	if h == 0 {
		return err
	}
	defer procCloseHandle.Call(h)
	r, _, err2 := procTerminateProcess.Call(h, 1)
	if r == 0 {
		return err2
	}
	return nil
}

// ============================================================================
// HTTP SECURITY MIDDLEWARE & API HANDLERS
// ============================================================================

func securityMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host != serverHostPort {
			http.Error(w, "Forbidden Host", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost {
			origin := r.Header.Get("Origin")
			expectedOrigin := "http://" + serverHostPort
			if origin != "" && origin != expectedOrigin {
				http.Error(w, "Forbidden Origin", http.StatusForbidden)
				return
			}
			ct := r.Header.Get("Content-Type")
			if !strings.HasPrefix(strings.ToLower(ct), "application/json") {
				http.Error(w, "Content-Type application/json required", http.StatusUnsupportedMediaType)
				return
			}
			tok := r.Header.Get("X-Token")
			if subtle.ConstantTimeCompare([]byte(tok), []byte(apiToken)) != 1 {
				http.Error(w, "Invalid Token", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func findProcessNameByPID(pid int) (string, bool) {
	mu.RLock()
	defer mu.RUnlock()
	for _, p := range currentStatus.Processes {
		if p.PID == pid {
			return p.Name, true
		}
	}
	return "", false
}

func apiStatus(w http.ResponseWriter, r *http.Request) {
	mu.RLock()
	data, err := json.Marshal(currentStatus)
	mu.RUnlock()
	if err != nil {
		http.Error(w, "Encoding failed", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(data)
}

func apiUpdateSettings(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	mu.RLock()
	updated := currentSettings
	// copy slices: JSON decoding would otherwise overwrite the live ones
	updated.Whitelist = append([]string{}, currentSettings.Whitelist...)
	updated.CustomRules = append([]CustomRule{}, currentSettings.CustomRules...)
	mu.RUnlock()

	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&updated); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}
	if err := validateSettings(&updated); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	mu.Lock()
	if updated.Port == "" {
		updated.Port = currentSettings.Port
	}
	oldStartup := currentSettings.WindowsStartup
	if updated.AutoCalibration && !currentSettings.AutoCalibration {
		calibrateForHardware(&updated)
	}
	currentSettings = updated
	currentStatus.Settings = updated
	saveSettingsUnlocked()
	mu.Unlock()

	if oldStartup != updated.WindowsStartup {
		setWindowsStartup(updated.WindowsStartup)
	}

	writeLog("CONFIG", fmt.Sprintf("Mode=%s | Profile=%s | AutoCal=%v | DiskIO=%v", updated.Mode, updated.Profile, updated.AutoCalibration, updated.DiskIoOptimize))
	go runCycle()
	w.WriteHeader(http.StatusOK)
}

func apiProcessAction(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	var req struct {
		PID    int    `json:"pid"`
		Action string `json:"islem"`
	}
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64*1024)).Decode(&req); err != nil {
		http.Error(w, "Invalid request", http.StatusBadRequest)
		return
	}

	if req.PID <= 4 || req.PID == selfPID {
		http.Error(w, "Protected process", http.StatusForbidden)
		return
	}
	if req.Action != "sikistir" && req.Action != "cpu_kis" && req.Action != "disk_kis" && req.Action != "iade" && req.Action != "sonlandir" {
		http.Error(w, "Unknown action", http.StatusBadRequest)
		return
	}
	procName, found := findProcessNameByPID(req.PID)
	if !found {
		http.Error(w, "Process not found or no longer active", http.StatusNotFound)
		return
	}
	mu.RLock()
	wl := append([]string(nil), currentSettings.Whitelist...)
	rules := append([]CustomRule(nil), currentSettings.CustomRules...)
	mu.RUnlock()

	if isProtected(procName, req.PID, wl) {
		http.Error(w, "Protected process", http.StatusForbidden)
		return
	}
	if rule := findCustomRule(procName, rules); rule != nil && rule.Action == "ignore" {
		http.Error(w, "Process protected by rule", http.StatusForbidden)
		return
	}

	switch req.Action {
	case "sikistir":
		gain := trimProcessRamWithGain(req.PID, 0)
		if gain < 0 {
			http.Error(w, "Trim failed", http.StatusInternalServerError)
			return
		}
		mu.Lock()
		totalTrimCount++
		totalReclaimedMB += gain
		mu.Unlock()
		writeLog("TRIM-RAM", fmt.Sprintf("PID %d trimmed (-%.1f MB).", req.PID, gain))
	case "cpu_kis":
		saveOriginalState(req.PID)
		if !hasOriginalPriority(req.PID) {
			http.Error(w, "Could not capture original process priority; no changes made", http.StatusInternalServerError)
			return
		}
		if err := setProcessPriority(req.PID, true); err != nil {
			http.Error(w, "CPU priority change failed: "+err.Error(), http.StatusInternalServerError)
			return
		}
		mu.Lock()
		cpuThrottledPIDs[req.PID] = "Manual"
		mu.Unlock()
		writeLog("CPU-LOW", fmt.Sprintf("PID %d priority lowered. Eco-Core affinity was not guessed.", req.PID))
	case "disk_kis":
		saveOriginalState(req.PID)
		if !hasOriginalDiskIO(req.PID) {
			http.Error(w, "Could not capture original disk I/O priority; no changes made", http.StatusInternalServerError)
			return
		}
		if err := setProcessDiskIO(req.PID, true); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		mu.Lock()
		lowIOPIDs[req.PID] = true
		manualIOPIDs[req.PID] = true
		mu.Unlock()
		writeLog("DISK-LOW", fmt.Sprintf("PID %d Disk I/O lowered.", req.PID))
	case "iade":
		restoreOriginalPriority(req.PID)
		restoreOriginalAffinity(req.PID)
		mu.RLock()
		_, tracked := origStates[req.PID]
		mu.RUnlock()
		if tracked {
			_ = restoreOriginalDiskIO(req.PID)
		}
		mu.Lock()
		delete(cpuThrottledPIDs, req.PID)
		delete(ramTrimmedPIDs, req.PID)
		delete(affinityPIDs, req.PID)
		delete(lowIOPIDs, req.PID)
		delete(manualIOPIDs, req.PID)
		delete(boostedPIDs, req.PID)
		delete(watchdogAlertPIDs, req.PID)
		delete(origStates, req.PID)
		mu.Unlock()
		writeLog("RESTORE", fmt.Sprintf("PID %d restored.", req.PID))
	case "sonlandir":
		if err := terminateProcess(req.PID); err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		writeLog("KILL", fmt.Sprintf("PID %d terminated.", req.PID))
	}

	go runCycle()
	w.WriteHeader(http.StatusOK)
}

func apiTrimAllRam(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	count, totalGain := trimAllEligible(false)
	standbyOK := trimStandbyMemory()
	if standbyOK {
		writeLog("TRIM-ALL", fmt.Sprintf("%d processes + Standby Cache trimmed, %.1f MB reclaimed.", count, totalGain))
	} else {
		writeLog("TRIM-ALL", fmt.Sprintf("%d processes trimmed, %.1f MB reclaimed (Standby Cache skipped: privilege unavailable).", count, totalGain))
	}
	go runCycle()
	w.WriteHeader(http.StatusOK)
}

func apiCleanDisk(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	cleaned := cleanTempFiles()
	mu.Lock()
	totalDiskCleanedMB += cleaned
	mu.Unlock()
	writeLog("DISK-CLEAN", fmt.Sprintf("Temp & cache cleanup freed %.1f MB.", cleaned))
	go runCycle()
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte(fmt.Sprintf(`{"freed_mb":%.2f}`, cleaned)))
}

func apiRestoreAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	n := restoreAllProcesses()
	writeLog("RESTORE-ALL", fmt.Sprintf("%d processes restored.", n))
	go runCycle()
	w.WriteHeader(http.StatusOK)
}

func apiExportConfig(w http.ResponseWriter, r *http.Request) {
	mu.RLock()
	data, _ := json.MarshalIndent(currentSettings, "", "  ")
	mu.RUnlock()
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Disposition", "attachment; filename=trimcore-profile.json")
	_, _ = w.Write(data)
}

func apiImportConfig(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	imported := defaultSettings() // missing fields keep their defaults
	mu.RLock()
	imported.Port = currentSettings.Port
	mu.RUnlock()
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256*1024)).Decode(&imported); err != nil {
		http.Error(w, "Invalid JSON", http.StatusBadRequest)
		return
	}
	if err := validateSettings(&imported); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	mu.Lock()
	if imported.Port == "" {
		imported.Port = currentSettings.Port
	}
	oldStartup := currentSettings.WindowsStartup
	currentSettings = imported
	currentStatus.Settings = imported
	saveSettingsUnlocked()
	mu.Unlock()
	if oldStartup != imported.WindowsStartup {
		setWindowsStartup(imported.WindowsStartup)
	}
	writeLog("IMPORT", "Profile imported.")
	go runCycle()
	w.WriteHeader(http.StatusOK)
}

func apiExit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "POST required", http.StatusMethodNotAllowed)
		return
	}
	w.WriteHeader(http.StatusOK)
	go func() {
		time.Sleep(200 * time.Millisecond)
		gracefulShutdown("TrimCore stopped via API.")
	}()
}

func serveUI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	page := strings.Replace(htmlUI, "__API_TOKEN__", apiToken, 1)
	_, _ = w.Write([]byte(page))
}

const htmlUI = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>TrimCore — Zero-Config RAM, CPU & Disk Optimizer</title>
<style>
  :root { --bg:#090d16; --card:#131c2e; --border:#25334d; --text:#f1f5f9; --muted:#94a3b8; --accent:#38bdf8; --ok:#22c55e; --warn:#f59e0b; --err:#ef4444; --panel:#0f172a; --input:#090d16; }
  body.light { --bg:#f1f5f9; --card:#ffffff; --border:#cbd5e1; --text:#0f172a; --muted:#475569; --accent:#0284c7; --ok:#16a34a; --warn:#d97706; --err:#dc2626; --panel:#e2e8f0; --input:#f8fafc; }
  * { box-sizing:border-box; margin:0; padding:0; font-family:system-ui,-apple-system,sans-serif; }
  body { background:var(--bg); color:var(--text); padding:14px; font-size:13px; }
  .wrap { max-width:1460px; margin:0 auto; }
  header { display:flex; justify-content:space-between; align-items:center; padding-bottom:12px; border-bottom:1px solid var(--border); margin-bottom:14px; flex-wrap:wrap; gap:10px; }
  h1 { font-size:18px; color:var(--accent); display:flex; align-items:center; gap:8px; }
  .pulse { width:10px; height:10px; background:var(--ok); border-radius:50%; display:inline-block; box-shadow:0 0 8px var(--ok); }
  .badge { padding:4px 9px; border-radius:6px; font-weight:700; font-size:11px; }
  .obs { background:rgba(56,189,248,.14); color:var(--accent); border:1px solid var(--accent); }
  .enf { background:rgba(34,197,94,.16); color:#86efac; border:1px solid var(--ok); }
  .game { background:rgba(245,158,11,.18); color:#fcd34d; border:1px solid var(--warn); }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:10px; margin-bottom:14px; }
  .card { background:var(--card); border:1px solid var(--border); border-radius:8px; padding:12px; }
  .title { color:var(--muted); font-size:11px; text-transform:uppercase; letter-spacing:.4px; margin-bottom:5px; }
  .val { font-size:20px; font-weight:700; }
  .sub { color:var(--muted); font-size:11px; margin-top:3px; }
  .bar { height:6px; background:var(--input); border-radius:4px; margin-top:7px; overflow:hidden; }
  .fill { height:100%; background:var(--accent); transition:width .25s; }
  .grid { display:grid; grid-template-columns:2.2fr 1.1fr; gap:14px; }
  @media(max-width:1050px){ .grid { grid-template-columns:1fr; } }
  .toolbar { display:flex; gap:8px; flex-wrap:wrap; align-items:center; margin-bottom:8px; }
  .toolbar input[type="text"] { max-width:210px; }
  table { width:100%; border-collapse:collapse; }
  th,td { padding:6px 7px; border-bottom:1px solid var(--border); text-align:left; }
  th { color:var(--muted); font-size:11px; }
  button { background:var(--accent); color:#090d16; border:none; padding:5px 8px; border-radius:5px; font-weight:600; cursor:pointer; font-size:11px; margin-right:3px; }
  button:hover { opacity:.9; }
  .b-ram { background:#22c55e; color:#052e16; }
  .b-cpu { background:var(--warn); color:#1c1917; }
  .b-disk { background:#06b6d4; color:#083344; }
  .b-aff { background:#a855f7; color:#faf5ff; }
  .b-ok { background:#334155; color:#f8fafc; }
  .b-err { background:var(--err); color:#fff; }
  .row2 { display:grid; grid-template-columns:1fr 1fr; gap:8px; }
  .row3 { display:grid; grid-template-columns:1fr 1fr 1fr; gap:6px; }
  .fg { margin-bottom:8px; }
  label { display:block; color:var(--muted); font-size:11px; margin-bottom:3px; }
  input,select,textarea { width:100%; background:var(--input); border:1px solid var(--border); color:var(--text); padding:5px 7px; border-radius:5px; font-size:12px; }
  .logs { background:var(--input); border:1px solid var(--border); border-radius:6px; padding:8px; height:155px; overflow-y:auto; font-family:monospace; font-size:11px; line-height:1.45; }
  .kor { color:var(--ok); font-weight:600; }
  .kis { color:var(--warn); font-weight:700; }
  .wd { color:var(--err); font-weight:700; }
  .tag { font-size:9px; padding:1px 4px; border-radius:3px; margin-left:4px; font-weight:700; }
  .t-new { color:#38bdf8; border:1px solid #38bdf8; }
  .t-fg { color:#22c55e; border:1px solid #22c55e; }
  .t-game { color:#fbbf24; border:1px solid #fbbf24; }
  .t-rule { color:#c084fc; border:1px solid #c084fc; }
  .rule-item { display:flex; justify-content:space-between; align-items:center; background:var(--input); border:1px solid var(--border); padding:5px 8px; border-radius:5px; margin-bottom:4px; font-size:11px; }
  .disk-pill { display:inline-block; background:var(--input); border:1px solid var(--border); padding:3px 7px; border-radius:5px; font-size:11px; margin-right:6px; margin-top:4px; }
  svg { width:100%; height:80px; background:var(--input); border-radius:6px; border:1px solid var(--border); }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1><span class="pulse"></span> <span id="t-brand">TrimCore</span></h1>
      <div class="sub" id="sys-line">Starting...</div>
    </div>
    <div style="display:flex; align-items:center; flex-wrap:wrap; gap:5px;">
      <button type="button" class="b-ok" id="btn-theme" onclick="toggleTheme()">☀ Light</button>
      <select id="f-lang" onchange="changeLanguage()" style="width:auto; padding:4px 7px;">
        <option value="en">EN</option>
        <option value="ru">RU</option>
        <option value="tr">TR</option>
        <option value="tk">TK</option>
      </select>
      <span id="mod-badge" class="badge enf" style="cursor:pointer;" onclick="quickToggleMode()" title="Click to toggle Enforce / Observe">ENFORCE</span>
      <button type="button" class="b-ok" id="btn-mode-toggle" onclick="quickToggleMode()" data-i18n="btnModeToggle">⇄ Mode</button>
      <span id="game-badge" class="badge game" style="display:none;" data-i18n="gameBoostBadge">🎮 GAME BOOST ACTIVE</span>
      <button class="b-ram" onclick="trimAllRam()" data-i18n="trimAll">⚡ Trim RAM</button>
      <button class="b-disk" onclick="cleanDisk()" data-i18n="cleanDisk">🧹 Clean Temp</button>
      <button class="b-ok" onclick="restoreAll()" data-i18n="restoreAll">↩ Restore All</button>
      <button class="b-ok" onclick="exportProfile()" data-i18n="btnExport">⬇ Export</button>
      <button class="b-ok" onclick="document.getElementById('imp-file').click()" data-i18n="btnImport">⬆ Import</button>
      <input type="file" id="imp-file" accept=".json" style="display:none;" onchange="importProfile(this)">
      <button class="b-err" onclick="exitApp()" data-i18n="btnExit">⏻ Quit</button>
    </div>
  </header>
  <div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px;background:var(--panel);border:1px solid var(--border);border-radius:7px;padding:7px 12px;margin-bottom:12px;font-size:12px;">
    <div>
      <span style="color:var(--muted);" data-i18n="panelUrlLabel">Web Panel URL:</span>
      <a id="panel-link" href="#" target="_blank" style="color:var(--accent);font-weight:700;text-decoration:none;margin-left:6px;">http://127.0.0.1:8090</a>
    </div>
    <div style="display:flex;gap:6px;">
      <button type="button" class="b-ok" onclick="copyPanelUrl()" data-i18n="btnCopyUrl">📋 Copy URL</button>
      <button type="button" class="b-ok" onclick="openPanelNewTab()" data-i18n="btnOpenPanel">🌐 Open Panel</button>
    </div>
  </div>

  <div class="kpis">
    <div class="card">
      <div class="title" data-i18n="sysRam">System RAM</div>
      <div class="val" id="ram-pct">%0</div>
      <div class="sub" id="ram-sub">0 / 0 MB</div>
      <div class="bar"><div class="fill" id="ram-bar"></div></div>
    </div>
    <div class="card">
      <div class="title" data-i18n="sysCpu">System CPU</div>
      <div class="val" id="cpu-pct">%0</div>
      <div class="sub" id="cpu-sub">0 cores</div>
      <div class="bar"><div class="fill" id="cpu-bar"></div></div>
    </div>
    <div class="card">
      <div class="title" data-i18n="diskActivity">Disk I/O & Temp Freed</div>
      <div class="val" id="disk-io" style="color:#22d3ee;">0.0 MB/s</div>
      <div class="sub"><span data-i18n="freedLbl">Temp Freed</span>: <span id="disk-freed">0 MB</span></div>
    </div>
    <div class="card">
      <div class="title" data-i18n="reclaimedRam">Reclaimed RAM</div>
      <div class="val" id="rec-mb" style="color:var(--ok);">0 MB</div>
      <div class="sub"><span data-i18n="autoTrim">Trims</span>: <span id="sik-cnt">0</span> | <span data-i18n="throttled">Throttled</span>: <span id="kis-cnt">0</span></div>
    </div>
    <div class="card">
      <div class="title" data-i18n="selfRam">Tool & Power Plan</div>
      <div class="val" id="self-ram">0 MB</div>
      <div class="sub" id="pwr-txt">Balanced</div>
    </div>
    <div class="card">
      <div class="title" data-i18n="uptimeTitle">System Uptime</div>
      <div class="val" id="sys-uptime">--</div>
      <div class="sub"><span data-i18n="processCountLabel">Processes</span>: <span id="process-count">0</span></div>
    </div>
    <div class="card">
      <div class="title" data-i18n="tempTitle">Temperatures (CPU / RAM / Disk)</div>
      <div class="val" id="temp-vals" style="font-size:15px;">CPU: -- | RAM: -- | Disk: --</div>
      <div class="sub" id="temp-src">Sensor: checking...</div>
    </div>
  </div>

  <div class="card" style="margin-bottom:14px;">
    <div style="display:flex; justify-content:space-between; flex-wrap:wrap; align-items:center; margin-bottom:6px;">
      <div class="title" style="margin:0;" data-i18n="trendTitle">Live Telemetry (Blue: RAM %, Green: CPU %)</div>
      <div id="disk-drives"></div>
    </div>
    <svg id="trend-svg" viewBox="0 0 600 80" preserveAspectRatio="none">
      <polyline id="ram-line" fill="none" stroke="#38bdf8" stroke-width="2" points=""></polyline>
      <polyline id="cpu-line" fill="none" stroke="#22c55e" stroke-width="2" points=""></polyline>
    </svg>
  </div>

  <div class="card" style="margin-bottom:14px;">
    <div class="title" style="margin-bottom:9px;">Resource Leaders · Top 5</div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px;">
      <div><div class="sub" style="margin-bottom:5px;">🔥 Highest CPU usage</div><div id="top-cpu" class="logs" style="height:112px;"></div></div>
      <div><div class="sub" style="margin-bottom:5px;">🧠 Highest RAM usage</div><div id="top-ram" class="logs" style="height:112px;"></div></div>
    </div>
    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:8px;margin-top:10px;padding-top:10px;border-top:1px solid var(--border);font-size:12px;">
      <div><span style="color:var(--muted);" data-i18n="anProtected">Protected:</span> <b id="an-prot">0</b></div>
      <div><span style="color:var(--muted);" data-i18n="anThrottled">Throttled:</span> <b id="an-throt" style="color:var(--warn);">0</b></div>
      <div><span style="color:var(--muted);" data-i18n="anWatchdog">Watchdog Alerts:</span> <b id="an-wd" style="color:var(--err);">0</b></div>
      <div><span style="color:var(--muted);" data-i18n="anAvgRam">Avg RAM (history):</span> <b id="an-avgram">0%</b></div>
      <div><span style="color:var(--muted);" data-i18n="anPeakCpu">Peak CPU (history):</span> <b id="an-peakcpu">0%</b></div>
      <div><span style="color:var(--muted);" data-i18n="anRamFree">Free RAM:</span> <b id="an-freeram" style="color:var(--ok);">0 MB</b></div>
    </div>
    <div id="battery-info" class="sub" style="margin-top:9px;">🔋 Battery: --</div>
  </div>

  <div class="grid">
    <div class="card">
      <div class="toolbar">
        <input type="text" id="ara" data-i18n-ph="searchPh" placeholder="Search process or PID..." oninput="renderTable()">
        <select id="sira-sec" onchange="renderTable()" style="width:auto; padding:4px 7px;">
          <option value="smart" data-i18n="sortSmart">Sort: Smart (RAM/Active)</option>
          <option value="ram" data-i18n="sortRam">Sort: RAM (High→Low)</option>
          <option value="cpu" data-i18n="sortCpu">Sort: CPU (High→Low)</option>
          <option value="disk" data-i18n="sortDisk">Sort: Disk I/O</option>
          <option value="name" data-i18n="sortName">Sort: Name (A→Z)</option>
        </select>
        <button type="button" id="btn-freeze" class="b-ok" onclick="toggleListFreeze()" data-i18n="freezeList">❄ Freeze List</button>
        <label style="margin:0; display:flex; align-items:center; gap:4px;">
          <input type="checkbox" id="sadece-aktif" onchange="renderTable()" style="width:auto;">
          <span data-i18n="onlyActive">Only active / throttled</span>
        </label>
        <span class="sub" id="fg-txt" style="margin-left:auto;">--</span>
      </div>
      <div style="overflow-x:auto;">
        <table>
          <thead>
            <tr>
              <th>PID</th>
              <th data-i18n="thProc">Process</th>
              <th>CPU</th>
              <th>RAM</th>
              <th>Disk I/O</th>
              <th data-i18n="thStatus">Status</th>
              <th data-i18n="thAction">Action</th>
            </tr>
          </thead>
          <tbody id="proc-tb"></tbody>
        </table>
      </div>
    </div>

    <div style="display:flex; flex-direction:column; gap:12px;">
      <div class="card">
        <div class="title" style="margin-bottom:8px;" data-i18n="rulesTitle">Zero-Config & Automation Rules</div>
        <div class="fg">
          <label><input type="checkbox" id="f-autocal" style="width:auto;"> <b style="color:var(--accent);" data-i18n="chkAutoCal">Auto-Calibrate thresholds to hardware (Recommended)</b></label>
          <label style="margin-top:3px;"><input type="checkbox" id="f-startup" style="width:auto;"> <b style="color:var(--ok);" data-i18n="chkStartup">Start automatically with Windows (Silent tray)</b></label>
        </div>
        <div class="row2">
          <div class="fg">
            <label data-i18n="lblMode">Mode</label>
            <select id="f-mod">
              <option value="enforce" data-i18n="optEnforce">Enforce (Auto)</option>
              <option value="observe" data-i18n="optObserve">Observe (Monitor)</option>
            </select>
          </div>
          <div class="fg">
            <label data-i18n="lblProfile">Preset Profile</label>
            <select id="f-profil" onchange="applyProfile()">
              <option value="auto" data-i18n="optAuto">🤖 Smart Auto</option>
              <option value="dengeli" data-i18n="optBalanced">Balanced</option>
              <option value="agresif" data-i18n="optAggressive">Aggressive</option>
              <option value="oyun" data-i18n="optGame">🎮 Gaming Mode</option>
              <option value="lowram" data-i18n="optLowRam">💾 Low RAM / VM</option>
            </select>
          </div>
        </div>
        <div class="row3">
          <div class="fg">
            <label data-i18n="lblMinRam">Min RAM (MB)</label>
            <input type="number" id="f-minram" min="0.1" step="0.5" value="1">
          </div>
          <div class="fg">
            <label data-i18n="lblMaxRam">Heavy RAM (MB)</label>
            <input type="number" id="f-ram" min="50" value="350">
          </div>
          <div class="fg">
            <label data-i18n="lblDiskEsik">Disk I/O (MB/s)</label>
            <input type="number" id="f-diskio" min="1" step="1" value="8">
          </div>
        </div>
        <div class="row3">
          <div class="fg">
            <label data-i18n="lblCpu">CPU Limit (%)</label>
            <input type="number" id="f-cpu" min="5" max="100" value="45">
          </div>
          <div class="fg">
            <label data-i18n="lblSysRam">Sys RAM (%)</label>
            <input type="number" id="f-sysram" min="30" max="99" value="75">
          </div>
          <div class="fg">
            <label data-i18n="lblPeriod">Auto-Trim (s)</label>
            <input type="number" id="f-per" min="0" max="300" value="20">
          </div>
        </div>
        <div class="fg">
          <label><input type="checkbox" id="f-oyun" style="width:auto;"> <span data-i18n="chkGame">Auto Game/Heavy App Boost (Priority + Background Clamp)</span></label>
          <label style="margin-top:3px;"><input type="checkbox" id="f-pwr" style="width:auto;"> <span data-i18n="chkPwr">Auto High-Performance Power Plan in games</span></label>
          <label style="margin-top:3px;"><input type="checkbox" id="f-diskopt" style="width:auto;"> <span data-i18n="chkDiskOpt">Throttle heavy background Disk I/O (prevent stutter)</span></label>
          <label style="margin-top:3px;"><input type="checkbox" id="f-tempclean" style="width:auto;"> <span data-i18n="chkTempClean">Auto-clean Temp folders every hour</span></label>
          <label style="margin-top:3px;"><input type="checkbox" id="f-browser" style="width:auto;"> <span data-i18n="chkBrowser">Optimize unfocused Browsers & Electron apps</span></label>
          <label style="margin-top:3px;"><input type="checkbox" id="f-bg" style="width:auto;"> <span data-i18n="chkBg">Smart background throttling</span></label>
          <label style="margin-top:3px;"><input type="checkbox" id="f-aff" style="width:auto;"> <span data-i18n="chkAff">CPU Affinity (bind throttled to eco-cores)</span></label>
          <label style="margin-top:3px;"><input type="checkbox" id="f-wd" style="width:auto;"> <span data-i18n="chkWd">Watchdog (memory leak & stuck CPU protection)</span></label>
          <label style="margin-top:3px;"><input type="checkbox" id="f-wdkill" style="width:auto;"> <span data-i18n="chkWdKill">Watchdog auto-kill critical background processes</span></label>
          <label style="margin-top:3px;"><input type="checkbox" id="f-piloto" style="width:auto;"> <span>Auto Battery Mode (aggressive throttle on battery, pause temp clean)</span></label>
          <label style="margin-top:3px;"><input type="checkbox" id="f-quiet" style="width:auto;"> <span>Quiet Hours (23:00–07:00: no auto-kill or batch trim)</span></label>
          <label style="margin-top:3px;"><input type="checkbox" id="f-trayalert" style="width:auto;"> <span>Tray balloon alerts (Watchdog & high RAM &gt;90%)</span></label>
        </div>
        <div class="fg">
          <label data-i18n="lblWl">Whitelist (comma separated)</label>
          <textarea id="f-wl" rows="2"></textarea>
        </div>
        <button style="width:100%;" onclick="saveSettings()" data-i18n="btnSave">Save & Apply</button>
      </div>

      <div class="card">
        <div class="title" style="margin-bottom:6px;" data-i18n="customRulesTitle">Per-Process Custom Rules</div>
        <div class="row2" style="margin-bottom:5px;">
          <input type="text" id="r-name" placeholder="chrome.exe">
          <select id="r-act">
            <option value="both" data-i18n="actBoth">Trim + Throttle</option>
            <option value="trim_only" data-i18n="actTrim">Trim RAM Only</option>
            <option value="throttle_only" data-i18n="actThrottle">Throttle CPU Only</option>
            <option value="kill_on_exceed" data-i18n="actKill">Kill on Exceed</option>
            <option value="ignore" data-i18n="actIgnore">Ignore (Protect)</option>
          </select>
        </div>
        <div class="row2" style="margin-bottom:6px;">
          <input type="number" id="r-ram" data-i18n-ph="phMaxRam" placeholder="Max RAM MB">
          <input type="number" id="r-cpu" data-i18n-ph="phMaxCpu" placeholder="Max CPU %">
        </div>
        <div class="row2" style="margin-bottom:6px;">
          <label style="display:flex;align-items:center;gap:4px;margin:0;"><input type="checkbox" id="r-eko" style="width:auto;"> <span data-i18n="lblEcoCore">Eco-Core</span></label>
          <label style="display:flex;align-items:center;gap:4px;margin:0;"><input type="checkbox" id="r-lowio" style="width:auto;"> <span data-i18n="lblLowDiskIO">Low Disk I/O</span></label>
        </div>
        <button class="b-aff" style="width:100%; margin-bottom:6px;" onclick="addRule()" data-i18n="btnAddRule">+ Add Rule</button>
        <div id="rules-list"></div>
      </div>

      <div class="card">
        <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:6px;gap:6px;">
          <div class="title" style="margin:0;" data-i18n="logsTitle">Live Logs</div>
          <input type="text" id="log-filter" placeholder="Filter (WATCHDOG, RESTORE...)" style="max-width:170px;padding:3px 6px;font-size:11px;" oninput="renderLogs()">
          <button type="button" class="b-ok" onclick="exportLogs()" style="padding:3px 6px;">⬇ Log</button>
        </div>
        <div class="sub" id="obs-preview" style="margin-bottom:5px;color:var(--warn);"></div>
        <div class="logs" id="log-box"></div>
      </div>
    </div>
  </div>
</div>

<script>
const API_TOKEN = "__API_TOKEN__";
const DICT = {
  en: {
    gameBoostBadge: "🎮 GAME BOOST ACTIVE",
    trimAll: "⚡ Trim RAM",
    cleanDisk: "🧹 Clean Temp",
    restoreAll: "↩ Restore All",
    btnExport: "⬇ Export",
    btnImport: "⬆ Import",
    btnExit: "⏻ Quit",
    panelUrlLabel: "Web Panel URL:",
    btnCopyUrl: "📋 Copy URL",
    btnOpenPanel: "🌐 Open Panel",
    sysRam: "System RAM",
    uptimeTitle: "System Uptime",
    processCountLabel: "Processes",
    sysCpu: "System CPU",
    coresSuffix: "cores",
    diskActivity: "Disk I/O & Temp Freed",
    freedLbl: "Temp Freed",
    reclaimedRam: "Reclaimed RAM",
    autoTrim: "Trims",
    throttled: "Throttled",
    selfRam: "Tool & Power Plan",
    focusPrefix: "Focus",
    trendTitle: "Live Telemetry (Blue: RAM %, Green: CPU %)",
    searchPh: "Search process or PID...",
    onlyActive: "Only active / throttled",
    freezeList: "❄ Freeze List",
    frozenList: "❄ Frozen (Hover/Pause)",
    sortSmart: "Sort: Smart (RAM/Active)",
    sortRam: "Sort: RAM (High→Low)",
    sortCpu: "Sort: CPU (High→Low)",
    sortDisk: "Sort: Disk I/O",
    sortName: "Sort: Name (A→Z)",
    thProc: "Process",
    thStatus: "Status",
    thAction: "Action",
    rulesTitle: "Zero-Config & Automation Rules",
    chkAutoCal: "Auto-Calibrate thresholds to hardware (Recommended)",
    chkStartup: "Start automatically with Windows (Silent tray)",
    lblMode: "Mode",
    optEnforce: "Enforce (Auto)",
    optObserve: "Observe (Monitor)",
    lblProfile: "Preset Profile",
    optAuto: "🤖 Smart Auto",
    optBalanced: "Balanced",
    optAggressive: "Aggressive",
    optGame: "🎮 Gaming Mode",
    optLowRam: "💾 Low RAM / VM",
    lblMinRam: "Min RAM (MB)",
    lblMaxRam: "Heavy RAM (MB)",
    lblDiskEsik: "Disk I/O (MB/s)",
    lblCpu: "CPU Limit (%)",
    lblSysRam: "Sys RAM (%)",
    lblPeriod: "Auto-Trim (s)",
    chkGame: "Auto Game/Heavy App Boost (Priority + Background Clamp)",
    chkPwr: "Auto High-Performance Power Plan in games",
    chkDiskOpt: "Throttle heavy background Disk I/O (prevent stutter)",
    chkTempClean: "Auto-clean Temp folders every hour",
    chkBrowser: "Optimize unfocused Browsers & Electron apps",
    chkBg: "Smart background throttling",
    chkAff: "CPU Affinity (bind throttled to eco-cores)",
    chkWd: "Watchdog (memory leak & stuck CPU protection)",
    chkWdKill: "Watchdog auto-kill critical background processes",
    lblWl: "Whitelist (comma separated)",
    btnSave: "Save & Apply",
    customRulesTitle: "Per-Process Custom Rules",
    actBoth: "Trim + Throttle",
    actTrim: "Trim RAM Only",
    actThrottle: "Throttle CPU Only",
    actKill: "Kill on Exceed",
    actIgnore: "Ignore (Protect)",
    btnAddRule: "+ Add Rule",
    lblEcoCore: "Eco-Core",
    lblLowDiskIO: "Low Disk I/O",
    logsTitle: "Live Logs",
    btnTrim: "Trim",
    btnLowCpu: "CPU↓",
    btnLowDisk: "Disk↓",
    btnRestore: "Restore",
    btnKill: "Kill",
    savedMsg: "Settings saved and applied.",
    phMaxRam: "Max RAM MB",
    phMaxCpu: "Max CPU %",
    tagPinned: "📌 PINNED",
    tagNew: "NEW",
    tagGame: "GAME",
    tagFocus: "FOCUS",
    tagRule: "RULE",
    confirmKill: "Kill PID {pid} ({name})?",
    confirmQuit: "Stop TrimCore?",
    tempTitle: "Temperatures (CPU / RAM / Disk)",
    btnModeToggle: "⇄ Toggle Mode",
    anProtected: "Protected:",
    anThrottled: "Throttled:",
    anWatchdog: "Watchdog Alerts:",
    anAvgRam: "Avg RAM (history):",
    anPeakCpu: "Peak CPU (history):",
    anRamFree: "Free RAM:"
  },
  tr: {
    gameBoostBadge: "🎮 OYUN MODU AKTİF",
    trimAll: "⚡ RAM Sıkıştır",
    cleanDisk: "🧹 Temp Temizle",
    restoreAll: "↩ İade Et",
    btnExport: "⬇ Dışa Aktar",
    btnImport: "⬆ İçe Aktar",
    btnExit: "⏻ Çıkış",
    panelUrlLabel: "Web Panel Adresi:",
    btnCopyUrl: "📋 Adresi Kopyala",
    btnOpenPanel: "🌐 Paneli Aç",
    sysRam: "Sistem RAM",
    uptimeTitle: "Sistem çalışma süresi",
    processCountLabel: "Süreç",
    sysCpu: "Sistem CPU",
    coresSuffix: "çekirdek",
    diskActivity: "Disk I/O & Temizlenen",
    freedLbl: "Temizlenen",
    reclaimedRam: "Kazanılan RAM",
    autoTrim: "Sıkıştırma",
    throttled: "Kısıtlı",
    selfRam: "Araç & Güç Planı",
    focusPrefix: "Odak",
    trendTitle: "Canlı Telemetri (Mavi: RAM %, Yeşil: CPU %)",
    searchPh: "Süreç veya PID ara...",
    onlyActive: "Sadece hareketli / kısıtlı",
    freezeList: "❄ Listeyi Dondur",
    frozenList: "❄ Dondu (Seçim Kolay)",
    sortSmart: "Sırala: Akıllı (RAM/Aktif)",
    sortRam: "Sırala: RAM (Yüksek→Düşük)",
    sortCpu: "Sırala: CPU (Yüksek→Düşük)",
    sortDisk: "Sırala: Disk I/O",
    sortName: "Sırala: İsim (A→Z)",
    thProc: "Süreç",
    thStatus: "Durum",
    thAction: "İşlem",
    rulesTitle: "Sıfır-Ayar & Otomasyon Kuralları",
    chkAutoCal: "Donanıma göre eşikleri otomatik ayarla (Önerilen)",
    chkStartup: "Windows açılışında otomatik başlat (Sessiz tepsi)",
    lblMode: "Mod",
    optEnforce: "Enforce (Otomatik)",
    optObserve: "Observe (İzle)",
    lblProfile: "Hazır Profil",
    optAuto: "🤖 Akıllı Otomatik",
    optBalanced: "Dengeli",
    optAggressive: "Agresif",
    optGame: "🎮 Oyun Modu",
    optLowRam: "💾 Düşük RAM / VM",
    lblMinRam: "Min RAM (MB)",
    lblMaxRam: "Ağır RAM (MB)",
    lblDiskEsik: "Disk I/O (MB/s)",
    lblCpu: "CPU Sınırı (%)",
    lblSysRam: "Sistem RAM (%)",
    lblPeriod: "Oto-Sıkıştır (sn)",
    chkGame: "Otomatik Oyun/Ağır Program Boost (Öncelik + Arka Plan Kısma)",
    chkPwr: "Oyunda otomatik Yüksek Performans güç planına geç",
    chkDiskOpt: "Arka planda yoğun Disk I/O yapanları kıs (takılmayı önle)",
    chkTempClean: "Saatlik otomatik Temp/Önbellek temizliği",
    chkBrowser: "Odak dışı Tarayıcı ve Electron uygulamalarını hafiflet",
    chkBg: "Akıllı arka plan kısıtlama",
    chkAff: "CPU Affinity (kısıtlıları son çekirdeklere bağla)",
    chkWd: "Watchdog (bellek sızıntısı ve takılan CPU koruması)",
    chkWdKill: "Watchdog kritik arka plan süreçlerini otomatik sonlandır",
    lblWl: "Whitelist (Virgülle ayırın)",
    btnSave: "Kaydet ve Uygula",
    customRulesTitle: "Süreç Bazlı Özel Kurallar",
    actBoth: "RAM Sıkıştır + CPU Kıs",
    actTrim: "Sadece RAM Sıkıştır",
    actThrottle: "Sadece CPU Kıs",
    actKill: "Sınırı Aşarsa Sonlandır",
    actIgnore: "Yoksay (Koru)",
    btnAddRule: "+ Kural Ekle",
    lblEcoCore: "Eko-Çekirdek",
    lblLowDiskIO: "Düşük Disk I/O",
    logsTitle: "Canlı Loglar",
    btnTrim: "RAM",
    btnLowCpu: "CPU↓",
    btnLowDisk: "Disk↓",
    btnRestore: "İade",
    btnKill: "Sonlandır",
    savedMsg: "Ayarlar kaydedildi ve uygulandı.",
    phMaxRam: "Maks RAM MB",
    phMaxCpu: "Maks CPU %",
    tagPinned: "📌 SABİT",
    tagNew: "YENİ",
    tagGame: "OYUN",
    tagFocus: "ODAK",
    tagRule: "KURAL",
    confirmKill: "PID {pid} ({name}) sonlandırılsın mı?",
    confirmQuit: "TrimCore kapatılsın mı?",
    tempTitle: "Sıcaklıklar (CPU / RAM / Disk)",
    btnModeToggle: "⇄ Mod Değiştir",
    anProtected: "Korumalı:",
    anThrottled: "Kısıtlı:",
    anWatchdog: "Watchdog Uyarı:",
    anAvgRam: "Ort. RAM (geçmiş):",
    anPeakCpu: "Tepe CPU (geçmiş):",
    anRamFree: "Boş RAM:"
  },
  ru: {
    gameBoostBadge: "🎮 ИГРОВОЙ БУСТ АКТИВЕН",
    trimAll: "⚡ Сжать RAM",
    cleanDisk: "🧹 Очистка Temp",
    restoreAll: "↩ Вернуть всё",
    btnExport: "⬇ Экспорт",
    btnImport: "⬆ Импорт",
    btnExit: "⏻ Выход",
    panelUrlLabel: "URL веб-панели:",
    btnCopyUrl: "📋 Копировать URL",
    btnOpenPanel: "🌐 Открыть панель",
    sysRam: "ОЗУ системы",
    uptimeTitle: "Время работы системы",
    processCountLabel: "Процессы",
    sysCpu: "ЦП системы",
    coresSuffix: "ядер",
    diskActivity: "Диск I/O и очистка",
    freedLbl: "Очищено",
    reclaimedRam: "Освобождено RAM",
    autoTrim: "Сжатий",
    throttled: "Ограничено",
    selfRam: "Утилита и питание",
    focusPrefix: "Окно",
    trendTitle: "Телеметрия (Синий: RAM %, Зелёный: CPU %)",
    searchPh: "Поиск процесса или PID...",
    onlyActive: "Только активные / ограниченные",
    freezeList: "❄ Заморозить список",
    frozenList: "❄ Заморожено (Пауза)",
    sortSmart: "Сорт: Умная (RAM/Актив)",
    sortRam: "Сорт: RAM (Убыв.)",
    sortCpu: "Сорт: CPU (Убыв.)",
    sortDisk: "Сорт: Диск I/O",
    sortName: "Сорт: Имя (A→Z)",
    thProc: "Процесс",
    thStatus: "Статус",
    thAction: "Действие",
    rulesTitle: "Автоматизация и правила",
    chkAutoCal: "Авто-калибровка под железо (Рекомендуется)",
    chkStartup: "Запускать вместе с Windows (в трее)",
    lblMode: "Режим",
    optEnforce: "Enforce (Авто)",
    optObserve: "Observe (Наблюдение)",
    lblProfile: "Профиль",
    optAuto: "🤖 Умный авто",
    optBalanced: "Сбалансированный",
    optAggressive: "Агрессивный",
    optGame: "🎮 Игровой режим",
    optLowRam: "💾 Мало ОЗУ / VM",
    lblMinRam: "Мин. RAM (МБ)",
    lblMaxRam: "Тяжёлая RAM (МБ)",
    lblDiskEsik: "Диск I/O (МБ/с)",
    lblCpu: "Лимит CPU (%)",
    lblSysRam: "ОЗУ системы (%)",
    lblPeriod: "Авто-сжатие (с)",
    chkGame: "Авто-буст игр и тяжёлых программ",
    chkPwr: "Высокая производительность в играх",
    chkDiskOpt: "Снижать приоритет фонового Disk I/O",
    chkTempClean: "Авто-очистка Temp каждый час",
    chkBrowser: "Оптимизация фоновых браузеров",
    chkBg: "Умное ограничение фона",
    chkAff: "CPU Affinity (перенос на эко-ядра)",
    chkWd: "Watchdog (утечки памяти и зависания)",
    chkWdKill: "Авто-завершение критичных фоновых процессов",
    lblWl: "Белый список",
    btnSave: "Сохранить и применить",
    customRulesTitle: "Правила для процессов",
    actBoth: "Сжатие + CPU",
    actTrim: "Только RAM",
    actThrottle: "Только CPU",
    actKill: "Завершить при превышении",
    actIgnore: "Игнорировать",
    btnAddRule: "+ Добавить",
    lblEcoCore: "Эко-ядро",
    lblLowDiskIO: "Низкий Disk I/O",
    logsTitle: "Журнал событий",
    btnTrim: "RAM",
    btnLowCpu: "CPU↓",
    btnLowDisk: "Диск↓",
    btnRestore: "Вернуть",
    btnKill: "Убить",
    savedMsg: "Настройки сохранены.",
    phMaxRam: "Макс RAM МБ",
    phMaxCpu: "Макс CPU %",
    tagPinned: "📌 ЗАКР.",
    tagNew: "НОВЫЙ",
    tagGame: "ИГРА",
    tagFocus: "ФОКУС",
    tagRule: "ПРАВИЛО",
    confirmKill: "Завершить PID {pid} ({name})?",
    confirmQuit: "Остановить TrimCore?",
    tempTitle: "Температура (CPU / RAM / Disk)",
    btnModeToggle: "⇄ Сменить режим",
    anProtected: "Защищено:",
    anThrottled: "Ограничено:",
    anWatchdog: "Оповещения Watchdog:",
    anAvgRam: "Сред. RAM:",
    anPeakCpu: "Пик CPU:",
    anRamFree: "Свободно RAM:"
  },
  tk: {
    gameBoostBadge: "🎮 OÝUN BOOST IŞJEŇ",
    trimAll: "⚡ RAM Gys",
    cleanDisk: "🧹 Temp Arassala",
    restoreAll: "↩ Yzyna Gaýtar",
    btnExport: "⬇ Eksport",
    btnImport: "⬆ Import",
    btnExit: "⏻ Çykyş",
    panelUrlLabel: "Web Panel Salgysy:",
    btnCopyUrl: "📋 Salgyny Göçür",
    btnOpenPanel: "🌐 Paneli Aç",
    sysRam: "Ulgam RAM",
    uptimeTitle: "Ulgamyň iş wagty",
    processCountLabel: "Prosesler",
    sysCpu: "Ulgam CPU",
    coresSuffix: "ýadro",
    diskActivity: "Disk I/O & Arassalanan",
    freedLbl: "Arassalanan",
    reclaimedRam: "Täzeden alnan RAM",
    autoTrim: "Gysmalar",
    throttled: "Çäklendirilen",
    selfRam: "Gural we Kuwwat",
    focusPrefix: "Penjire",
    trendTitle: "Janly Telemetriýa (Gök: RAM %, Ýaşyl: CPU %)",
    searchPh: "Proses ýa-da PID gözle...",
    onlyActive: "Diňe işjeň / çäklendirilen",
    freezeList: "❄ Sanawy Doňdur",
    frozenList: "❄ Doňdy (Arakesme)",
    sortSmart: "Tertip: Akylly (RAM/Işjeň)",
    sortRam: "Tertip: RAM (Ýokary→Pes)",
    sortCpu: "Tertip: CPU (Ýokary→Pes)",
    sortDisk: "Tertip: Disk I/O",
    sortName: "Tertip: Ady (A→Z)",
    thProc: "Proses",
    thStatus: "Ýagdaýy",
    thAction: "Amal",
    rulesTitle: "Nol-Sazlama we Awtomatlaşdyryş",
    chkAutoCal: "Enjama görä awto-kalibrle (Maslahat berilýär)",
    chkStartup: "Windows açylanda awtomatiki başlat",
    lblMode: "Tertip",
    optEnforce: "Enforce (Awto)",
    optObserve: "Observe (Gözegçilik)",
    lblProfile: "Profil",
    optAuto: "🤖 Akylly Awto",
    optBalanced: "Dengeli",
    optAggressive: "Agresiw",
    optGame: "🎮 Oýun Tertibi",
    optLowRam: "💾 Pes RAM / VM",
    lblMinRam: "Min RAM (MB)",
    lblMaxRam: "Agyr RAM (MB)",
    lblDiskEsik: "Disk I/O (MB/s)",
    lblCpu: "CPU Çägi (%)",
    lblSysRam: "Ulgam RAM (%)",
    lblPeriod: "Awto-Gysma (sek)",
    chkGame: "Awto Oýun/Agyr Programma Boost",
    chkPwr: "Oýunda Ýokary Öndürijilik kuwwat meýilnamasy",
    chkDiskOpt: "Arka planda agyr Disk I/O peselt",
    chkTempClean: "Her sagat Temp bukjalaryny awto-arassala",
    chkBrowser: "Fokusda däl brauzerleri ýeňilleşdir",
    chkBg: "Akylly arka plan çäklendirmesi",
    chkAff: "CPU Affinity (eko-ýadrolara bagla)",
    chkWd: "Watchdog (ýat syzmasy we doňan CPU)",
    chkWdKill: "Watchdog arka plan proseslerini awto-öçürsin",
    lblWl: "Ak sanaw",
    btnSave: "Ýatda Sakla we Ulan",
    customRulesTitle: "Ýörite Proses Düzgünleri",
    actBoth: "RAM Gys + CPU Peselt",
    actTrim: "Diňe RAM",
    actThrottle: "Diňe CPU",
    actKill: "Çäkden geçse Öçür",
    actIgnore: "Gora",
    btnAddRule: "+ Düzgün Goş",
    lblEcoCore: "Eko-Ýadro",
    lblLowDiskIO: "Pes Disk I/O",
    logsTitle: "Janly Ýazgylar",
    btnTrim: "RAM",
    btnLowCpu: "CPU↓",
    btnLowDisk: "Disk↓",
    btnRestore: "Gaýtar",
    btnKill: "Öçür",
    savedMsg: "Sazlamalar ýatda saklanyldy.",
    phMaxRam: "Maks RAM MB",
    phMaxCpu: "Maks CPU %",
    tagPinned: "📌 BERK.",
    tagNew: "TÄZE",
    tagGame: "OÝUN",
    tagFocus: "FOKUS",
    tagRule: "DÜZGÜN",
    confirmKill: "PID {pid} ({name}) öçürilsinmi?",
    confirmQuit: "TrimCore ýapylsynmy?",
    tempTitle: "Temperatura (CPU / RAM / Disk)",
    btnModeToggle: "⇄ Tertibi Üýtget",
    anProtected: "Goralýan:",
    anThrottled: "Çäklendirilen:",
    anWatchdog: "Watchdog Duýduryş:",
    anAvgRam: "Ortaça RAM:",
    anPeakCpu: "Ýokary CPU:",
    anRamFree: "Boş RAM:"
  }
};

function esc(s) {
  return String(s ?? '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

function apiPost(url, bodyObj) {
  return fetch(url, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Token': API_TOKEN },
    body: bodyObj !== undefined ? JSON.stringify(bodyObj) : '{}'
  });
}

let lastData = null;
let firstLoad = true;
let lastMode = "";
let activeLang = (function() {
  try {
    const saved = localStorage.getItem("trimcore_lang");
    if (saved && DICT[saved]) return saved;
  } catch (e) {}
  return "";
})();
let customRules = [];

function t(key) {
  const lang = activeLang || "en";
  return (DICT[lang] && DICT[lang][key]) || DICT.en[key] || key;
}

function applyUiLanguage(lang) {
  activeLang = DICT[lang] ? lang : "en";
  try { localStorage.setItem("trimcore_lang", activeLang); } catch (e) {}
  document.documentElement.lang = activeLang;
  const sel = document.getElementById("f-lang");
  if (sel) sel.value = activeLang;
  document.querySelectorAll("[data-i18n]").forEach(el => {
    el.innerText = t(el.getAttribute("data-i18n"));
  });
  document.querySelectorAll("[data-i18n-ph]").forEach(el => {
    el.placeholder = t(el.getAttribute("data-i18n-ph"));
  });
}

async function changeLanguage() {
  const sel = document.getElementById("f-lang");
  applyUiLanguage(sel ? sel.value : activeLang);
  if (lastData && lastData.ayar) {
    lastData.ayar.dil = activeLang;
    renderTable(true);
  }
  await saveSettings(true);
}

function applyProfile() {
  const p = document.getElementById('f-profil').value;
  if (p === 'auto') {
    document.getElementById('f-autocal').checked = true;
  } else {
    document.getElementById('f-autocal').checked = false;
    if (p === 'dengeli') {
      document.getElementById('f-minram').value = 1;
      document.getElementById('f-cpu').value = 45;
      document.getElementById('f-ram').value = 350;
      document.getElementById('f-diskio').value = 8;
      document.getElementById('f-sysram').value = 75;
      document.getElementById('f-per').value = 20;
    } else if (p === 'agresif') {
      document.getElementById('f-minram').value = 0.5;
      document.getElementById('f-cpu').value = 25;
      document.getElementById('f-ram').value = 180;
      document.getElementById('f-sysram').value = 65;
      document.getElementById('f-per').value = 10;
    } else if (p === 'oyun') {
      document.getElementById('f-cpu').value = 25;
      document.getElementById('f-ram').value = 220;
      document.getElementById('f-diskio').value = 4;
      document.getElementById('f-oyun').checked = true;
      document.getElementById('f-pwr').checked = true;
    } else if (p === 'lowram') {
      document.getElementById('f-minram').value = 0.5;
      document.getElementById('f-ram').value = 140;
      document.getElementById('f-sysram').value = 60;
      document.getElementById('f-per').value = 8;
    }
  }
}

function renderRules() {
  document.getElementById('rules-list').innerHTML = customRules.map((r, idx) =>
    '<div class="rule-item"><span><b>' + esc(r.surec_adi) + '</b> [' + esc(r.aksiyon) + '] ' +
    (r.max_ram_mb > 0 ? esc(r.max_ram_mb) + 'MB ' : '') +
    (r.max_cpu_pct > 0 ? esc(r.max_cpu_pct) + '% ' : '') +
    (r.eko_cekirdek ? '[Eco] ' : '') +
    (r.dusuk_disk_io ? '[LowIO] ' : '') +
    '</span><button class="b-err" style="padding:2px 6px;" data-del-rule="' + idx + '">✕</button></div>'
  ).join('');
}

async function addRule() {
  const name = document.getElementById('r-name').value.trim();
  if (!name) return;
  customRules.push({
    surec_adi: name,
    aksiyon: document.getElementById('r-act').value,
    max_ram_mb: parseFloat(document.getElementById('r-ram').value) || 0,
    max_cpu_pct: parseFloat(document.getElementById('r-cpu').value) || 0,
    eko_cekirdek: document.getElementById('r-eko').checked,
    dusuk_disk_io: document.getElementById('r-lowio').checked
  });
  document.getElementById('r-name').value = '';
  renderRules();
  await saveSettings(true);
}

async function deleteRule(idx) {
  customRules.splice(idx, 1);
  renderRules();
  await saveSettings(true);
}

function drawTrend(history) {
  if (!history || history.length < 2) return;
  const n = history.length;
  const rPts = [], cPts = [];
  for (let i = 0; i < n; i++) {
    const x = (i / (n - 1)) * 600;
    const ry = 75 - (Math.min(Math.max(history[i].ram, 0), 100) / 100) * 68;
    const cy = 75 - (Math.min(Math.max(history[i].cpu, 0), 100) / 100) * 68;
    rPts.push(x.toFixed(1) + ',' + ry.toFixed(1));
    cPts.push(x.toFixed(1) + ',' + cy.toFixed(1));
  }
  document.getElementById('ram-line').setAttribute('points', rPts.join(' '));
  document.getElementById('cpu-line').setAttribute('points', cPts.join(' '));
}

let listManualFreeze = false;
let mouseOverTable = false;
let pinnedPID = 0;
let lastClickTime = 0;

function toggleListFreeze() {
  listManualFreeze = !listManualFreeze;
  const btn = document.getElementById('btn-freeze');
  if (btn) {
    btn.className = listManualFreeze ? 'b-cpu' : 'b-ok';
    btn.innerText = listManualFreeze ? t("frozenList") : t("freezeList");
  }
  if (!listManualFreeze) renderTable(true);
}

function selectRow(pid) {
  pinnedPID = (pinnedPID === pid) ? 0 : pid;
  lastClickTime = Date.now();
  renderTable(true);
}

function renderTable(force) {
  if (!lastData) return;
  const searchFocused = document.activeElement && document.activeElement.id === 'ara';
  const recentClick = (Date.now() - lastClickTime) < 3500;
  if (!force && (listManualFreeze || mouseOverTable || searchFocused || recentClick)) return;

  const q = document.getElementById('ara').value.toLowerCase().trim();
  const onlyActive = document.getElementById('sadece-aktif').checked;
  const sortMode = (document.getElementById('sira-sec') && document.getElementById('sira-sec').value) || 'smart';
  const rows = [];

  let items = (lastData.surecler || []).slice();
  if (sortMode === 'ram') {
    items.sort((a, b) => (b.ram_mb - a.ram_mb) || (a.pid - b.pid));
  } else if (sortMode === 'cpu') {
    items.sort((a, b) => (b.cpu_yuzde - a.cpu_yuzde) || (a.pid - b.pid));
  } else if (sortMode === 'disk') {
    items.sort((a, b) => (b.disk_mbs - a.disk_mbs) || (a.pid - b.pid));
  } else if (sortMode === 'name') {
    items.sort((a, b) => a.isim.localeCompare(b.isim) || (a.pid - b.pid));
  }

  if (pinnedPID > 0) {
    const idx = items.findIndex(x => x.pid === pinnedPID);
    if (idx > 0) {
      const [sel] = items.splice(idx, 1);
      items.unshift(sel);
    }
  }

  let shown = 0;
  items.forEach(s => {
    if (s.pid !== pinnedPID) {
      if (q && !s.isim.toLowerCase().includes(q) && String(s.pid) !== q) return;
      if (onlyActive && !s.durum.startsWith('Throttled') && !s.oyun_algilandi && !s.watchdog_uyari && s.cpu_yuzde < 2 && s.disk_mbs < 0.5 && s.ram_mb < 35 && !s.yeni) return;
      if (!q && shown >= 75) return;
    }
    shown++;

    let cls = '';
    if (s.oyun_algilandi) cls = 'kis';
    else if (s.korumali) cls = 'kor';
    else if (s.watchdog_uyari) cls = 'wd';
    else if (s.durum.startsWith('Throttled')) cls = 'kis';

    let tags = '';
    if (s.pid === pinnedPID) tags += '<span class="tag t-rule">' + esc(t("tagPinned")) + '</span>';
    if (s.yeni) tags += '<span class="tag t-new">' + esc(t("tagNew")) + '</span>';
    if (s.oyun_algilandi) tags += '<span class="tag t-game">' + esc(t("tagGame")) + '</span>';
    else if (s.aktif_odak) tags += '<span class="tag t-fg">' + esc(t("tagFocus")) + '</span>';
    if (s.ozel_kural) tags += '<span class="tag t-rule">' + esc(t("tagRule")) + '</span>';

    let act = '-';
    if (!s.korumali) {
      act = '<button class="b-ram" data-act="sikistir" data-pid="' + s.pid + '">' + esc(t("btnTrim")) + '</button>';
      if (s.durum.startsWith('Throttled') || s.affinity_eko || s.dusuk_io) {
        act += '<button class="b-ok" data-act="iade" data-pid="' + s.pid + '">' + esc(t("btnRestore")) + '</button>';
      } else {
        act += '<button class="b-cpu" data-act="cpu_kis" data-pid="' + s.pid + '">' + esc(t("btnLowCpu")) + '</button>';
        act += '<button class="b-disk" data-act="disk_kis" data-pid="' + s.pid + '">' + esc(t("btnLowDisk")) + '</button>';
      }
      act += '<button class="b-err" data-act="sonlandir" data-pid="' + s.pid + '" data-name="' + esc(s.isim) + '">' + esc(t("btnKill")) + '</button>';
    }

    const rowStyle = (s.pid === pinnedPID) ? ' style="background:rgba(56,189,248,0.14);cursor:pointer;"' : ' style="cursor:pointer;"';
    rows.push('<tr' + rowStyle + ' data-row-pid="' + s.pid + '">' +
      '<td>' + s.pid + '</td>' +
      '<td title="' + esc((s.exe_path || 'Path unavailable') + (s.calisma_suresi ? ' | Runtime: ' + s.calisma_suresi : '')) + '"><b>' + esc(s.isim) + '</b>' + tags + (s.calisma_suresi ? '<div class="sub">' + esc(s.calisma_suresi) + '</div>' : '') + '</td>' +
      '<td>%' + s.cpu_yuzde.toFixed(1) + '</td>' +
      '<td>' + s.ram_mb.toFixed(1) + ' MB</td>' +
      '<td>' + s.disk_mbs.toFixed(2) + ' MB/s</td>' +
      '<td class="' + cls + '">' + esc(s.durum) + '</td>' +
      '<td>' + act + '</td>' +
    '</tr>');
  });

  document.getElementById('proc-tb').innerHTML = rows.join('');
}

async function refresh() {
  try {
    const ctrl = new AbortController();
    const tid = setTimeout(() => ctrl.abort(), 3500);
    const r = await fetch('/api/durum', { cache: 'no-store', signal: ctrl.signal });
    clearTimeout(tid);
    const d = await r.json();
    lastData = d;

    if (firstLoad) {
      applyUiLanguage(activeLang || d.ayar.dil || "en");
      document.getElementById('f-autocal').checked = d.ayar.oto_kalibrasyon !== false;
      document.getElementById('f-startup').checked = !!d.ayar.windows_baslangic;
      document.getElementById('f-mod').value = d.ayar.mod;
      document.getElementById('f-profil').value = d.ayar.profil || 'auto';
      document.getElementById('f-minram').value = d.ayar.min_optimize_ram_mb ?? 1;
      document.getElementById('f-ram').value = d.ayar.max_surec_ram_mb;
      document.getElementById('f-diskio').value = d.ayar.disk_io_esik_mbs ?? 8;
      document.getElementById('f-cpu').value = d.ayar.cpu_esik_yuzde;
      document.getElementById('f-sysram').value = d.ayar.ram_esik_yuzde;
      document.getElementById('f-per').value = d.ayar.toplu_periyot_sn ?? 20;
      document.getElementById('f-oyun').checked = d.ayar.oyun_modu_koruma !== false;
      document.getElementById('f-pwr').checked = d.ayar.oto_oyun_guc_plani !== false;
      document.getElementById('f-diskopt').checked = d.ayar.disk_io_optimizasyon !== false;
      document.getElementById('f-tempclean').checked = !!d.ayar.oto_temp_temizlik;
      document.getElementById('f-browser').checked = d.ayar.tarayici_optimizasyon !== false;
      document.getElementById('f-bg').checked = d.ayar.arka_plan_kisitla !== false;
      document.getElementById('f-aff').checked = d.ayar.cpu_affinity_aktif !== false;
      document.getElementById('f-wd').checked = d.ayar.watchdog_aktif !== false;
      document.getElementById('f-wdkill').checked = !!d.ayar.watchdog_otomatik_sonlandir;
      document.getElementById('f-piloto').checked = d.ayar.pil_oto_mod !== false;
      document.getElementById('f-quiet').checked = !!d.ayar.sessiz_saat_aktif;
      document.getElementById('f-trayalert').checked = d.ayar.tepsi_uyari_aktif !== false;
      document.getElementById('f-wl').value = (d.ayar.whitelist || []).join(', ');
      customRules = d.ayar.ozel_kurallar || [];
      renderRules();
      firstLoad = false;
    }

    // keep the form in sync when the mode is changed from the tray
    if (lastMode !== d.ayar.mod) {
      document.getElementById('f-mod').value = d.ayar.mod;
      lastMode = d.ayar.mod;
    }

    document.getElementById('sys-line').innerText = d.isletim_sistemi + ' | ' + d.cekirdek_sayisi + ' ' + t("coresSuffix") + ' | ' + d.zaman;
    document.getElementById('kis-cnt').innerText = d.kisitli_sayisi || 0;
    document.getElementById('sik-cnt').innerText = d.sikistirma_sayisi || 0;
    document.getElementById('rec-mb').innerText = (d.kazanilan_ram_mb || 0).toFixed(1) + ' MB';
    document.getElementById('fg-txt').innerText = t("focusPrefix") + ': ' + (d.aktif_pencere || '-');
    document.getElementById('pwr-txt').innerText = 'Power: ' + (d.guc_plani || 'Balanced');
    document.getElementById('sys-uptime').innerText = d.sistem_calisma_suresi || '--';
    document.getElementById('process-count').innerText = d.surec_sayisi || 0;

    const procList = Array.isArray(d.surecler) ? d.surecler : [];
    const topFive = (key) => procList.slice().sort((a,b) => (Number(b[key]) || 0) - (Number(a[key]) || 0)).slice(0,5);
    const makeLeaders = (items, key, suffix) => items.length ? items.map((p,i) =>
      '<div style="display:flex;justify-content:space-between;gap:8px;margin:2px 0;"><span>' + (i+1) + '. ' + esc(p.isim) + ' <span style="color:#64748b">(' + p.pid + ')</span></span><b>' + (Number(p[key]) || 0).toFixed(1) + ' ' + suffix + '</b></div>'
    ).join('') : '<span style="color:#64748b">No process data yet</span>';
    document.getElementById('top-cpu').innerHTML = makeLeaders(topFive('cpu_yuzde'), 'cpu_yuzde', '%');
    document.getElementById('top-ram').innerHTML = makeLeaders(topFive('ram_mb'), 'ram_mb', 'MB');
    const bat = d.batarya || {};
    document.getElementById('battery-info').innerText = bat.mevcut
      ? '🔋 Battery: ' + (bat.yuzde >= 0 ? bat.yuzde + '%' : 'percentage unavailable') + ' · ' + (bat.durum || 'Unknown')
      : '🔌 Battery: Desktop / not detected';

    const b = document.getElementById('mod-badge');
    b.innerText = d.ayar.mod.toUpperCase();
    b.className = 'badge ' + (d.ayar.mod === 'enforce' ? 'enf' : 'obs');

    document.getElementById('game-badge').style.display = d.oyun_modu_aktif ? 'inline-block' : 'none';

    document.getElementById('ram-pct').innerText = '%' + d.ram_yuzde.toFixed(1);
    document.getElementById('ram-sub').innerText = d.kullanilan_ram_mb.toFixed(0) + ' / ' + d.toplam_ram_mb.toFixed(0) + ' MB';
    document.getElementById('ram-bar').style.width = Math.min(d.ram_yuzde, 100) + '%';

    document.getElementById('cpu-pct').innerText = '%' + d.cpu_yuzde.toFixed(1);
    document.getElementById('cpu-sub').innerText = d.cekirdek_sayisi + ' ' + t("coresSuffix");
    document.getElementById('cpu-bar').style.width = Math.min(d.cpu_yuzde, 100) + '%';

    document.getElementById('disk-io').innerText = (d.toplam_disk_mbs || 0).toFixed(2) + ' MB/s';
    document.getElementById('disk-freed').innerText = (d.temizlenen_disk_mb || 0).toFixed(1) + ' MB';
    document.getElementById('self-ram').innerText = d.arac_ram_mb.toFixed(2) + ' MB';

    document.getElementById('disk-drives').innerHTML = (d.diskler || []).map(x =>
      '<span class="disk-pill">💿 <b>' + esc(x.surucu) + '</b> ' + x.bos_gb.toFixed(1) + ' / ' + x.toplam_gb.toFixed(0) + ' GB (%' + x.kullanim_pct.toFixed(0) + ')</span>'
    ).join('');

    drawTrend(d.gecmis);
    renderTable();
    const hist = Array.isArray(d.gecmis) ? d.gecmis : [];
    const avgRam = hist.length ? (hist.reduce((a, b) => a + (b.ram || 0), 0) / hist.length) : 0;
    const peakCpu = hist.length ? Math.max(...hist.map(x => x.cpu || 0)) : 0;
    const protCnt = procList.filter(p => p.korumali).length;
    document.getElementById('an-prot').innerText = protCnt;
    document.getElementById('an-throt').innerText = d.kisitli_sayisi || 0;
    document.getElementById('an-wd').innerText = d.watchdog_uyari_sayi || 0;
    document.getElementById('an-avgram').innerText = avgRam.toFixed(1) + '%';
    document.getElementById('an-peakcpu').innerText = peakCpu.toFixed(1) + '%';
    document.getElementById('an-freeram').innerText = Math.max(0, (d.toplam_ram_mb || 0) - (d.kullanilan_ram_mb || 0)).toFixed(0) + ' MB';
    const fmtT = (v) => (v && v > 0) ? v.toFixed(1) + '°C' : 'N/A';
    document.getElementById('temp-vals').innerText = 'CPU: ' + fmtT(d.cpu_sicaklik_c) + ' | RAM: ' + fmtT(d.ram_sicaklik_c) + ' | Disk: ' + fmtT(d.disk_sicaklik_c);
    document.getElementById('temp-src').innerText = 'Sensor: ' + (d.sicaklik_kaynak || 'N/A');
    const obsEl = document.getElementById('obs-preview');
    if (obsEl) {
      obsEl.innerText = (d.ayar.mod === 'observe' && d.gozlem_etkilenen_sayi > 0)
        ? 'Observe preview: ' + d.gozlem_etkilenen_sayi + ' process(es) would be throttled/trimmed in Enforce mode.'
        : '';
    }
    renderLogs();
  } catch (e) {}
}

async function processAction(pid, action) {
  await apiPost('/api/surec-islem', { pid: pid, islem: action });
  refresh();
}

async function trimAllRam() {
  await apiPost('/api/ram-hepsi');
  refresh();
}

async function cleanDisk() {
  await apiPost('/api/disk-temizle');
  refresh();
}

async function restoreAll() {
  await apiPost('/api/tumunu-iade');
  refresh();
}

function exportProfile() {
  window.location.href = '/api/export';
}

async function importProfile(input) {
  const file = input.files[0];
  if (!file) return;
  const txt = await file.text();
  const res = await fetch('/api/import', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Token': API_TOKEN },
    body: txt
  });
  input.value = '';
  if (!res.ok) alert('Error: ' + await res.text());
  firstLoad = true;
  refresh();
}

async function exitApp() {
  if (!confirm(t("confirmQuit"))) return;
  await apiPost('/api/cikis');
}

async function saveSettings(silent) {
  if (!lastData) return; // never save the empty form over real settings
  const cur = (lastData && lastData.ayar) || {};
  const payload = {
    dil: document.getElementById('f-lang').value || "en",
    oto_kalibrasyon: document.getElementById('f-autocal').checked,
    windows_baslangic: document.getElementById('f-startup').checked,
    mod: document.getElementById('f-mod').value,
    profil: document.getElementById('f-profil').value,
    izleme_araligi_sn: cur.izleme_araligi_sn || 1,
    toplu_periyot_sn: parseInt(document.getElementById('f-per').value) || 0,
    min_optimize_ram_mb: parseFloat(document.getElementById('f-minram').value) || 1,
    max_surec_ram_mb: parseFloat(document.getElementById('f-ram').value) || 350,
    disk_io_esik_mbs: parseFloat(document.getElementById('f-diskio').value) || 8,
    cpu_esik_yuzde: parseFloat(document.getElementById('f-cpu').value) || 45,
    ardisik_tetik_sayi: cur.ardisik_tetik_sayi || 1,
    ram_esik_yuzde: parseFloat(document.getElementById('f-sysram').value) || 75,
    oyun_modu_koruma: document.getElementById('f-oyun').checked,
    oto_oyun_guc_plani: document.getElementById('f-pwr').checked,
    disk_io_optimizasyon: document.getElementById('f-diskopt').checked,
    oto_temp_temizlik: document.getElementById('f-tempclean').checked,
    tarayici_optimizasyon: document.getElementById('f-browser').checked,
    arka_plan_kisitla: document.getElementById('f-bg').checked,
    cpu_affinity_aktif: document.getElementById('f-aff').checked,
    otomatik_iade: cur.otomatik_iade !== false,
    watchdog_aktif: document.getElementById('f-wd').checked,
    watchdog_ram_mb: cur.watchdog_ram_mb || 1800,
    watchdog_cpu_sn: cur.watchdog_cpu_sn || 15,
    watchdog_otomatik_sonlandir: document.getElementById('f-wdkill').checked,
    pil_oto_mod: document.getElementById('f-piloto').checked,
    sessiz_saat_aktif: document.getElementById('f-quiet').checked,
    sessiz_baslangic_saat: cur.sessiz_baslangic_saat ?? 23,
    sessiz_bitis_saat: cur.sessiz_bitis_saat ?? 7,
    tepsi_uyari_aktif: document.getElementById('f-trayalert').checked,
    max_log_boyut_mb: cur.max_log_boyut_mb || 2,
    whitelist: document.getElementById('f-wl').value.split(',').map(x=>x.trim()).filter(Boolean),
    ozel_kurallar: customRules
  };
  const res = await apiPost('/api/ayar', payload);
  if (!res.ok) {
    alert('Error: ' + await res.text() + ' (reload the page if TrimCore was restarted)');
    return;
  }
  firstLoad = true;
  if (!silent) alert(t("savedMsg"));
  refresh();
}

document.getElementById('proc-tb').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-act]');
  if (btn) {
    e.stopPropagation();
    lastClickTime = Date.now();
    const pid = parseInt(btn.getAttribute('data-pid'), 10);
    const act = btn.getAttribute('data-act');
    if (act === 'sonlandir') {
      const name = btn.getAttribute('data-name') || '';
      const msg = t('confirmKill').replace('{pid}', pid).replace('{name}', name);
      if (!confirm(msg)) return;
    }
    processAction(pid, act);
    return;
  }
  const tr = e.target.closest('tr[data-row-pid]');
  if (tr) {
    selectRow(parseInt(tr.getAttribute('data-row-pid'), 10));
  }
});

document.getElementById('rules-list').addEventListener('click', (e) => {
  const btn = e.target.closest('button[data-del-rule]');
  if (btn) {
    deleteRule(parseInt(btn.getAttribute('data-del-rule'), 10));
  }
});

const tblEl = document.querySelector('table');
if (tblEl) {
  tblEl.addEventListener('mouseenter', () => { mouseOverTable = true; });
  tblEl.addEventListener('mouseleave', () => { mouseOverTable = false; renderTable(true); });
}
document.addEventListener('visibilitychange', () => {
  if (!document.hidden) refresh();
});
const panelUrl = window.location.origin || "http://127.0.0.1:8090";
const plEl = document.getElementById("panel-link");
if (plEl) { plEl.href = panelUrl; plEl.innerText = panelUrl; }
function openPanelNewTab() { window.open(panelUrl, "_blank"); }
function copyPanelUrl() {
  if (navigator.clipboard) navigator.clipboard.writeText(panelUrl).catch(()=>{});
}

function applyTheme(theme) {
  const isLight = theme === 'light';
  document.body.classList.toggle('light', isLight);
  const btn = document.getElementById('btn-theme');
  if (btn) btn.innerText = isLight ? '🌙 Dark' : '☀ Light';
  try { localStorage.setItem('trimcore_theme', isLight ? 'light' : 'dark'); } catch (e) {}
}

async function quickToggleMode() {
  const sel = document.getElementById('f-mod');
  if (!sel) return;
  sel.value = (sel.value === 'enforce') ? 'observe' : 'enforce';
  await saveSettings(true);
}

function toggleTheme() {
  applyTheme(document.body.classList.contains('light') ? 'dark' : 'light');
}
(function() {
  try { applyTheme(localStorage.getItem('trimcore_theme') || 'dark'); } catch (e) {}
})();

function renderLogs() {
  if (!lastData) return;
  const f = (document.getElementById('log-filter')?.value || '').toLowerCase().trim();
  const list = (lastData.son_loglar || []).filter(l => !f || l.toLowerCase().includes(f));
  document.getElementById('log-box').innerHTML = list.map(esc).join('<br>');
}

function exportLogs() {
  if (!lastData || !lastData.son_loglar) return;
  const blob = new Blob([lastData.son_loglar.join('\n')], { type: 'text/plain;charset=utf-8' });
  const a = document.createElement('a');
  a.href = URL.createObjectURL(blob);
  a.download = 'trimcore-logs.txt';
  a.click();
  URL.revokeObjectURL(a.href);
}

refresh();
setInterval(() => {
  if (!document.hidden) refresh();
}, 1500);
</script>
</body>
</html>`
