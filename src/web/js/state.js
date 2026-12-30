// Shared mutable UI state and constants
let chains = [];
let proxyInfo = { configured: false, maskedUrl: "" };
let netLogItems = [];
let netLogTotal = 0;
let netLogFilter = "all";
let selectedNetLogSeq = 0;
let netLogPollTimer = null;
const NET_LOG_TRIGGERS = new Set([
  "btc.networkInfo", "web3.sendOnline", "web3.simulate", "web3.receipt",
  "btc.multiOutSend",
  "btc.psbtCreate", "btc.psbtFinalize",
  "btc.inspectTx", "btc.advancedBuildTx", "btc.rbfBump",
  "btc.cpfpAccelerate", "btc.broadcastRawHex",
  "btc.backendTest", "btc.walletScan", "btc.wifSweep",
  "btc.spvSyncTip", "btc.stonewallBuild", "btc.fiatRates",
  "btc.p2pSyncHeaders", "btc.p2pScanFilters", "btc.p2pFetchMatchedBlocks",
  "btc.payjoinSend", "btc.bip353Resolve"
]);
let lastBalanceBtcNum = null;
let fiatEnabled = false;
let fiatRates = null;
let hwiDevices = [];
let lastSpAddress = "";
let lastSpDerivedAddr = "";
let lastSeedQrVal = "";
let lastSeedQrCompact = false;
let seedQrRevealed = false;
let lastSpvStatus = null;
let activeChainId = "btc";
let lastTestChainId = "btc-testnet";
let wallets = [];
let contacts = [];
let utxos = [];
let scannedSlots = [];
let bip329Labels = [];
let bip329Map = new Map();
let lastSingleDesc = null;
let bip85Mnemonic = "";
let bip85Revealed = false;
let bbqrParts = [];
let bbqrIdx = 0;
let bbqrTimer = null;
let bbqrPlaying = false;
let bbqrProtocol = "bbqr";     // "bbqr" | "bcur"
let bbqrExportSource = null;   // { kind: "psbt"|"vault", payload, fileType, inputFormat, urType }
let bbqrDecodeMode = "psbt";   // "psbt" | "vault" | "watchdesc"
let qrCamStream = null;
let qrCamScanTimer = null;
let qrCollectedFrames = new Set();
let airGapState = { airGapMode: false, networkOnline: false, activeAdapterCount: 0, activeAdaptersSummary: "" };
let xrandomBytes = [];
let xrandomLastPt = null;
let lastBip38Export = "";
let bip38ExportRevealed = false;
let clipAutoClearTimer = null;
let qrTargetAddr = "";
let qrTargetSensitive = false;
let pendingLabelEdit = null;
let activeUtxoSub = "utxos";
let activeToolSub = "msg";
let feeRates = { hour: 0, halfHour: 0, fastest: 0 };
let selectedFeeTier = "half";
let btcUseTaproot = false;
let btcAddrKind = "segwit";
let activeTxScene = "normal";
let opRetMode = "text";
let runesMode = "transfer";
let activeCoopMode = "psbt";
let selectedUtxoKeys = new Set();
let muSigMyPubHex = "";
let muSigSessionId = "";
let muSigSortedPubs = [];
let muSigLastPsig = "";
let lastScriptVault = null;
let txInspectorState = null;
let txInspectorStage = "pre";
let pendingFeePrompt = null;
let activeWalletId = "";
let walletModalMode = "create";
let selectedWordCount = 12;
let modalPreferTaproot = false;
let modalDefaultAddrKind = "segwit";
const BTC_KIND_ENUM_TO_NAME = ["segwit", "taproot", "legacy", "nested"];
const BTC_KIND_NAME_TO_ENUM = { segwit: 0, taproot: 1, legacy: 2, nested: 3 };
const BTC_KIND_LABELS = { segwit: "SegWit", taproot: "Taproot", nested: "Nested (3...)", legacy: "Legacy (1...)" };
let lastPreviewData = null;
let generatedPreviewData = null;
let generatedMnemonic = "";
let currentDraftId = "";
let currentChallengeIndices = [];
let mnemonicRevealed = false;
let mnemonicGenSeq = 0;
let msKeySource = "reuse";
let msLocalXpubInfo = null;
let msPreviewData = null;
let msPreviewTimer = 0;
let msPreviewSeq = 0;
let lastPsbtSummary = null;
let lastMyXpubInfo = null;
let pendingConfirmResolve = null;
let hasInspectorResult = false;
let toastTimer = 0;
let activeBtcBranch = 0;
let activeBtcSlotIndex = 0;
let activeBtcSlotAddress = "";
let btcHdState = { isHd: false, receiveIndex: 0, changeIndex: 0, autoRotateChange: true, receiveSlots: [], changeSlots: [] };
let lastPqcBundle = null;
let lastBtcExposure = null;
let activeHelpBtn = null;
let helpPinned = false;

const NO_DRAG_SEL = "button, input, select, textarea, a, label, .win-btn, .icon-btn, .btn";

let balanceHistoryPoints = [];
let onChainBalanceTimeline = [];
let activeBalHistRange = "all";
let lastTorStatus = null;
let lastPjUri = "";
let lastMsAddrOrHash = "";
let lastTapTreeAddr = "";

let activeLedgerRegDevPath = "";
let lastLedgerHmacHex = "";

