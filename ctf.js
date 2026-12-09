/* Inspector CTF · Sixth Form Edition — flag checking, hints and capture codes.
   Flags are stored only as SHA-256 hashes, so reading this file won't give you the answers. */
(function () {
  "use strict";

  // ---------- SHA-256 (pure JS, works without HTTPS) ----------
  function sha256(str) {
    var ascii = unescape(encodeURIComponent(str));
    function rr(v, a) { return (v >>> a) | (v << (32 - a)); }
    var maxWord = Math.pow(2, 32), i, j, result = "", words = [], bitLen = ascii.length * 8;
    var hash = [], k = [], pc = 0, comp = {};
    for (var c = 2; pc < 64; c++) {
      if (!comp[c]) {
        for (i = 0; i < 313; i += c) comp[i] = c;
        hash[pc] = (Math.pow(c, 0.5) * maxWord) | 0;
        k[pc++] = (Math.pow(c, 1 / 3) * maxWord) | 0;
      }
    }
    hash = hash.slice(0, 8);
    ascii += "\x80";
    while (ascii.length % 64 - 56) ascii += "\x00";
    for (i = 0; i < ascii.length; i++) { j = ascii.charCodeAt(i); words[i >> 2] |= j << ((3 - i) % 4) * 8; }
    words[words.length] = (bitLen / maxWord) | 0;
    words[words.length] = bitLen;
    for (j = 0; j < words.length;) {
      var w = words.slice(j, j += 16), old = hash;
      hash = hash.slice(0, 8);
      for (i = 0; i < 64; i++) {
        var w15 = w[i - 15], w2 = w[i - 2], a = hash[0], e = hash[4];
        var t1 = hash[7] + (rr(e, 6) ^ rr(e, 11) ^ rr(e, 25)) + ((e & hash[5]) ^ (~e & hash[6])) + k[i] +
          (w[i] = i < 16 ? w[i] : (w[i - 16] + (rr(w15, 7) ^ rr(w15, 18) ^ (w15 >>> 3)) + w[i - 7] + (rr(w2, 17) ^ rr(w2, 19) ^ (w2 >>> 10))) | 0);
        var t2 = (rr(a, 2) ^ rr(a, 13) ^ rr(a, 22)) + ((a & hash[1]) ^ (a & hash[2]) ^ (hash[1] & hash[2]));
        hash = [(t1 + t2) | 0].concat(hash);
        hash[4] = (hash[4] + t1) | 0;
      }
      for (i = 0; i < 8; i++) hash[i] = (hash[i] + old[i]) | 0;
    }
    for (i = 0; i < 8; i++) for (j = 3; j + 1; j--) { var b = (hash[i] >> (j * 8)) & 255; result += (b < 16 ? "0" : "") + b.toString(16); }
    return result;
  }

  // ---------- challenge registry ----------
  function H(s) { var b = atob(s), o = ""; for (var i = 0; i < b.length; i++) o += String.fromCharCode(b.charCodeAt(i) ^ 37); return JSON.parse(o); }
  function unseal(hex, key) { var out = "", ks = "", i; for (i = 0; i < hex.length / 2; i++) { if (i % 32 === 0) ks = sha256(key + "|" + (i / 32)); out += String.fromCharCode(parseInt(hex.substr(i * 2, 2), 16) ^ parseInt(ks.substr((i % 32) * 2, 2), 16)); } return out.slice(0, 3) === "OK:" ? out.slice(3) : ""; }
  window.CTF = { sha256: sha256, unseal: unseal };
  var C = [
    { id: "c1", n: 1, tier: "training", title: "The Locked Button", panel: "Elements", pts: 50, url: "01-locked-button.html",
      hash: "33ecfa5f7f1ffd0eeddda6011ca3a51aec54598d89adcf53a21bcc04f65eea6c", hints: H("fgdsS1ZVQEZRBVFNQAVCV0BcBUdQUVFKSwsFck1cBUZESwJRBVxKUAVGSUxGTgVMURoHCQUHcU1ABRlHUFFRSksbBVFEQgVNRFYFREsFRFFRV0xHUFFABUZESUlAQQVBTFZER0lAQQsHCQUHYUBJQFFABVFNQAVBTFZER0lAQQVEUVFXTEdQUUAFTEsFUU1ABWBJQEhAS1FWBVVES0BJCQVRTUBLBUZJTEZOBVFNQAVHUFFRSksLB3g="), lesson: ["Anything rendered in the browser can be changed by its user: buttons, form limits, hidden fields.", "Authorisation has to be enforced server-side; the client is only a view."] },
    { id: "c2", n: 2, tier: "training", title: "Password in Plain Sight", panel: "Sources", pts: 50, url: "02-password.html",
      hash: "632a842d36abc29cb75eb4a920ae0064dfe2f22e4ec4ad53e831c1e3426b70f1", hints: H("fgdjTEtBBVFNQAVGSkFABVFNRFEFRk1ARk5WBVFNQAVVRFZWUkpXQQsHCQUHalVASwVRTUAFdkpQV0ZAVgVVREtASQVES0EFV0BEQQVJSkJMSwtPVgsHCQUHaUpKTgVDSlcFUU1ABRgYGAVGSkhVRFdMVkpLCwVxTUAFVURWVlJKV0EFTFYFSksFUU1ABUlMS0AFREdKU0AFTFELB3g="), lesson: ["A check that runs in JavaScript ships its secret to every visitor.", "Passwords are verified server-side against salted hashes, never compared in client code."] },
    { id: "c3", n: 3, tier: "training", title: "Cookie Monster", panel: "Application", pts: 50, url: "03-cookie-monster.html",
      hash: "30872f96c128f2b077b90d4d51857886457bfbd2e124c414034c59251d823b0b", hints: H("fgdxTUAFVkxRQAVBQEZMQUBWBVJNSgVcSlAFRFdABUdcBVdAREFMS0IFRAVGSkpOTEALBwkFB2RVVUlMRkRRTEpLBVVES0BJBRsFdlFKV0RCQAUbBWZKSk5MQFYFDWNMV0BDSl0fBXZRSldEQkAFUURHDAsHCQUHZk1ES0JABUZRQ3pXSklABUNXSkgFVlFQQUBLUQVRSgVEQUhMSwkFUU1ASwVXQENXQFZNCwd4"), lesson: ["Cookies live on the client, so the client can rewrite them.", "Real sessions use an unguessable ID, or a token signed with a server-side key."] },
    { id: "c4", n: 4, tier: "training", title: "Talk to the Console", panel: "Console", pts: 50, url: "04-console.html",
      hash: "da033f4813f7ea9c4f47dec50466bd333ce9df5e2a62f81dc5669e2a6b99ebb8", hints: H("fgdqVUBLBVFNQAVmSktWSklACwVxTUAFQUBTQElKVUBXBUlAQ1EFRAVIQFZWREJACwcJBQdxXFVABU1ASVUNDAVES0EFVVdAVlYFYEtRQFcLBwkFB3ZAUQVWRkpXQAUYBRQVFRUVFRUJBVFNQEsFRklMRk4FSktGQAVISldACwd4"), lesson: ["The Console runs arbitrary JavaScript in the page's context, including assignments to its variables.", "Scores, prices and totals must be recomputed on the server."] },
    { id: "c5", n: 5, tier: "training", title: "Wiretap", panel: "Network", pts: 50, url: "05-wiretap.html",
      hash: "b8947e620638d701c12537c460503defb0b5f78a0034503ebf1ca9b1643be1b6", hints: H("fgdxTUAFVURCQAVJSkRBVgVMUVYFQURRRAVDV0pIBUQFVkBVRFdEUUAFQ0xJQAVEQ1FAVwVMUQVKVUBLVgsHCQUHalVASwVRTUAFa0BRUkpXTgVVREtASQkFUU1ASwVXQENXQFZNBVZKBUxRBVdARkpXQVYFUU1ABVdAVFBAVlFWCwcJBQdqVUBLBVVXSkNMSUALT1ZKSwVES0EFV0BEQQVRTUAFd0BWVUpLVkAFUURHCwVpSkpOBUNKVwVDTEBJQVYFUU1ABVVEQkAFS0BTQFcFQUxWVUlEXFYLB3g="), lesson: ["The Network panel shows every request and the full response, not just what the page chooses to render.", "APIs should return only the fields the client needs (data minimisation)."] },
    { id: "c6", n: 6, tier: "core", title: "Minified Gatekeeper", panel: "Sources + breakpoints", pts: 100, url: "06-gatekeeper.html",
      hash: "05db38c68c14a019740c5762fc4b768574b23b218ad74d1c98da9d4b85946610", hints: H("fgdoTEtMQ0xAQQVGSkFABUxWBVZRTElJBUZKQUALBXFNQAV2SlBXRkBWBVVES0BJBU1EVgVEBVVXQFFRXAhVV0xLUQVHUFFRSksfBV4FWAcJBQdxTUAFVURWVlJKV0EFTFYFS0BTQFcFUldMUVFASwVKUFEfBUxRBUxWBUdQTElRBURRBVdQSwVRTEhACwV1RFBWQAVRTUAFRkpBQAVEQ1FAVwVMUQVNRFYFR0BASwVHUExJUQsHCQUHdkBRBUQFR1dARE5VSkxLUQVKSwVRTUAFSUxLQAVRTURRBUZKSFVEV0BWBVxKUFcFTEtVUFEJBVZQR0hMUQVRTUAFQ0pXSAkFREtBBVdAREEFUU1ABUlKRkRJBVNEV0xER0lAVgVMSwVRTUAFdkZKVUAFVURLQAsHeA=="), lesson: ["Minification and obfuscation slow a reader down; they are not access control.", "A debugger shows every value the code computes, whatever the source looks like."] },
    { id: "c7", n: 7, tier: "core", title: "Three Layers Deep", panel: "C# / JS", pts: 100, url: "07-three-layers.html",
      hash: "70298e468cf0309254b9bc2680cc29862cb8c4b15860226c175ef8be74f0f86d", hints: H("fgdgREZNBUlEXEBXBU1EVgVEBVFASUkfBUlKSk4FRFEFUk1MRk0FRk1EV0RGUUBXVgVEVVVARFcLBWdEVkATEQVQVkBWBWQIfwVECF8FFQgcBQ4FCgVES0EFGAVVREFBTEtCCwcJBQdsQwVMUQVJSkpOVgVJTE5ABWdEVkATEQVHUFEFQUBGSkFAVgVRSgVXUEdHTFZNCQVWSkhAUU1MS0IFTURWBVZNTENRQEEFUU1ABUlAUVFAV1YFQ0xXVlELBW5AUwJWBUlQRk5cBUtQSEdAVwVIRFFRQFdWCwcJBQdwS0FKBXdqcRQWCQVRTUBLBWdEVkATEQkFUU1ASwVXQERBBVFNQAVXQFZQSVEFRFYFVURMV1YFSkMFTUBdBUFMQkxRVgsHeA=="), lesson: ["Encoding changes representation and needs no key, so anyone can reverse it.", "Stacking encodings adds effort, not secrecy. Only encryption with a secret key gives confidentiality."] },
    { id: "c8", n: 8, tier: "core", title: "Mask Off", panel: "C# / JS", pts: 100, url: "08-mask-off.html",
      hash: "9eda20718e49e49871826b2b19fb7fd7c605808946277e0b2fee83d22a4584d5", hints: H("fgd9ancFTFYFTFFWBUpSSwVMS1NAV1ZAHwUNVQV9ancFTgwFfWp3BU4FGAVVCwcJBQdkBUpLQAhHXFFABU5AXAVNRFYFSktJXAUXEBMFVUpWVkxHSUAFU0RJUEBWCwVxV1wFUU1ASAVESUkLBwkFB2NKVwVAREZNBU5AXAUVCBcQEAkFfWp3BUBTQFdcBUdcUUAJBUZKS1NAV1EFUUoFUUBdUQkFREtBBVVXTEtRBUxRBUpLSVwFTEMFTFEFRkpLUURMS1YFZnxnYHdeCwd4"), lesson: ["A cipher is only as strong as its key space: 8 bits is 256 tries.", "Known plaintext (here, the flag format) lets you recognise the right key automatically."] },
    { id: "c9", n: 9, tier: "main", title: "Forged Signature", panel: "Application + C# / JS", pts: 200, url: "09-forged-signature.html",
      hash: "7a67e4f1288ccbeb4b567bfcd50421ae33e01b2ba5f0c51892b63d89a9f1c280", hints: H("fgdxTUAFVURXUQVHQENKV0AFUU1ABUFKUQVMVgVnRFZAExELBWFARkpBQAVMUQsFcU1ABVVEV1EFRENRQFcFUU1ABUFKUQVGTURLQkBWBVJNQEsFUU1ABUZKS1FAS1EFRk1ES0JAVgsHCQUHZkpIVURXQAVRTUAFUUpOQEtWBUNKVwVEQUQFREtBBURBRwVMSwVRTUAFQUBHUEIFSUpCHwVKS0AFRk1EV0RGUUBXBUZNREtCQEEFR1wFFAkFREtBBVZKBUFMQQVRTUAFVkxCS0RRUFdACwcJBQdxTUAFVkxCS0RRUFdABUxWBVFNQAVWUEgFSkMFUU1ABUZNRFdERlFAVwVGSkFAVgVKQwVRTUAFQUBGSkFAQQVvdmprCQVISkEFFxATCQVEVgVRUkoFTUBdBUFMQkxRVgsFZ1BMSUEFREsFREFITEsFUUpOQEsFREtBBVVQUQVMUQVMSwVRTUAFRkpKTkxACwd4"), lesson: ["A checksum detects accidents; anyone can recompute it, so it cannot detect tampering.", "Real tokens use an HMAC or digital signature made with a key the client never sees."] },
    { id: "c10", n: 10, tier: "main", title: "Little Bobby Tables", panel: "SQL", pts: 200, url: "10-bobby-tables.html",
      hash: "00bbff280d1bdc280b1d9c38620b43076ca91f20e54c4dac36931a8195ca8a90", hints: H("fgdxXFVABUQFVkxLQklABVRQSlFACwV3QERBBVFNQAVAV1dKVwkFUU1ASwVJSkpOBURRBU1KUgVcSlBXBVFAXVEFVkxRVgVMS1ZMQUAFUU1ABVRQQFdcCwcJBQdmSUpWQAVRTUAFVlFXTEtCBVxKUFdWQElDBURLQQVEQUEFRAVGSktBTFFMSksFUU1EUQVMVgVESVJEXFYFUVdQQAsFY0xLTFZNBVJMUU0FCAgFUUoFRkpISEBLUQVKUFEFUU1ABVdAVlELBwkFB3BrbGprBXZgaWBmcQVJQFFWBVxKUAVXQERBBURLSlFNQFcFUURHSUAFTEMFUU1ABUZKSVBISwVGSlBLUVYFSERRRk0FDVFNV0BABU1AV0AMCwV2dGlMUUAFSUxWUVYFTFFWBVFER0lAVgVMSwVWVElMUUB6SERWUUBXBQ1GSklQSEtWHwVLREhACQVWVEkMCwd4"), lesson: ["Concatenating input into SQL lets data become code.", "Parameterised queries keep the two apart; least-privilege database accounts limit the damage."] },
    { id: "c11", n: 11, tier: "main", title: "Wiretap II", panel: "C# / JS", pts: 200, url: "11-wiretap-2.html",
      hash: "4b308d84c6adf8def95457e4e158ea03254980d1b44d5f11b1d52ce64ceef41f", hints: H("fgdjTElRQFcFQ0xXVlEfBUpLSVwFVURGTkBRVgVRSgVBQFZRTEtEUUxKSwVVSldRBREREREFSERRUUBXCwcJBQdxZnUFVkBCSEBLUVYFRkRLBURXV0xTQAVKUFEFSkMFSldBQFcFSlcFUVJMRkALBXFNQAVWQFQFRkpJUEhLBVZEXFYFUk1AV0AFQERGTQVVRFxJSkRBBUdASUpLQlYLBwkFB3ZKV1EFUU1ABVVKV1EIEREREQVXSlJWBUdcBVZAVAkFQVdKVQVBUFVJTEZEUUAFVkBUBVNESVBAVgkFT0pMSwVRTUAFVURcSUpEQQVNQF0FREtBBUZKS1NAV1EFTFEFUUoFZHZmbGwLB3g="), lesson: ["Packet switching does not guarantee order; TCP sequence numbers let the receiver rebuild the stream.", "Anything sent unencrypted can be reassembled by whoever captures the packets."] },
    { id: "c12", n: 12, tier: "main", title: "Rainbow Hunt", panel: "C# / JS", pts: 200, url: "12-rainbow-hunt.html",
      hash: "c342ed435dee9f0851dde7de598d788f11a6834e9723b9718ef6c1a4cfc7ec56", hints: H("fgd8SlAFRkRLS0pRBVdAU0BXVkAFRAVNRFZNCQVHUFEFXEpQBUZESwVNRFZNBUJQQFZWQFYFREtBBUZKSFVEV0ALBwkFB3FNQAVVRFZWUkpXQQVVSklMRlwFUUBJSVYFXEpQBVFNQAVWTURVQAVKQwVAU0BXXAVVRFZWUkpXQR8FSktABUlMVlEFUkpXQQVDSklJSlJAQQVHXAVRUkoFQUxCTFFWCwcJBQdpSkpVBUpTQFcFQFNAV1wFUkpXQQVES0EFQFNAV1wFS1BIR0BXBRUVCBwcCQVNRFZNBVJKV0EOS1BIR0BXBVJMUU0Fdm1kCBcQEwkFRkpIVURXQAVSTFFNBVFNQAVEQUhMSwVNRFZNBURWBUlKUkBXRkRWQAVNQF0LB3g="), lesson: ["Unsalted fast hashes fall to dictionary attacks: 30,000 guesses take milliseconds.", "Store passwords with a per-user salt and a slow algorithm (bcrypt, scrypt, Argon2)."] },
    { id: "c13", n: 13, tier: "stretch", title: "Keygen", panel: "C# / JS", pts: 300, url: "13-keygen.html",
      hash: "a9d78e37ac2c9479251d0e362202c8df6d6cd6d8128428823c31b71976e426c7", hints: H("fgd8SlAFTURTQAVRTUAFRk1ARk5MS0IFRkpBQAkFVkoFXEpQBUZESwVXUEsFTFELBXJNRFEFQUpAVgVAREZNBUlKSlUFVURWVgVBQFVAS0EFSksaBwkFB2BERk0FSUBRUUBXBUxWBUZNQEZOQEEFSksFTFFWBUpSSwkFUFZMS0IFRAVGRFdXXAVDV0pIBVFNQAVJQFFRQFdWBUdAQ0pXQAVMUQsFdkpJU0AFSUBDUQVRSgVXTEJNUR8FSktJXAUXEwVKVVFMSktWBVVAVwVVSlZMUUxKSwsHCQUHY0pXBVVKVkxRTEpLBUwJBVFXXAVkCH8FREtBBU5AQFUFUU1ABUlAUVFAVwVSTUBXQAUNDUYFCAUCZAIMBQ8FEAUOBUZEV1dcBQ4FTAwFAAUXEwVAVFBESVYFUURXQkBRfkx4HgVRTUBLBVBVQURRQAVGRFdXXAVAXURGUUlcBURWBVFNQAVGSkFABUFKQFYLB3g="), lesson: ["Any validation shipped to the user can be read, run and inverted.", "Licence and integrity checks need a secret the user does not hold, such as a server-side signature."] },
    { id: "c14", n: 14, tier: "stretch", title: "Follow the Phish II", panel: "Headers + C# / JS", pts: 300, url: "14-phish-2.html",
      hash: "2813cad5740df10080287e13f31c9f908681abb12c1fbf40349118b81318b56c", hints: H("fgdxTUAFY1dKSAVJTEtABUxWBU9QVlEFUUBdUQVRTUAFVkBLQUBXBVFcVUBBCwVyTUxGTQVNQERBQFdWBURXQAVEQUFAQQVHXAVIRExJBVZAV1NAV1YFRElKS0IFUU1ABVJEXBoHCQUHd0BGQExTQEEFREtBBXdAUVBXSwh1RFFNBVZNSlIFUU1ABVdAREkFVkBLQUxLQgVNSlZRCwVgS1FAVwVMUVYFV0BCTFZRQFdAQQVBSkhETEsFUUoFSlVASwVRTUAFQFNMQUBLRkAFSUpGTkBXCwcJBQdxTUAFSUpGTkBXBUtKUUAFTFYFfWp3QEEFUkxRTQVEBVdAVUBEUUxLQgVOQFwLBXFNQAVOQFwFTFYFUU1ABUZESFVETEJLBUtESEAFTEsFSktABUpDBVFNQAV9CAVNQERBQFdWHwV9ancFR1xRQAVMBVJMUU0FTkBcfkwFAAVOQFwLaUBLQlFNeAsHeA=="), lesson: ["Display names and logos are free to fake; Received headers and SPF results record who actually sent a message.", "Incident response chains small facts together: header, then infrastructure, then data."] }
  ];
  var DECOYS = ["47dd6f5f81c27c0677c456a1baa25cc7ce6706213272310acf95f7da98d9ada8", "f9c75c793b00b1baa4de0afe799434d8d67791376a0ff04196c545ecde726c74", "c0fd9a2db65ff5f8f0a1249311b370e7a1ffb6403a67157193b356504f2c4ff4"];

  // ---------- teams + capture codes ----------
  var TEAMS = [{"id": "t1", "name": "Firewall Foxes", "short": "FF", "color": "#C2410C"}, {"id": "t2", "name": "Packet Pandas", "short": "PP", "color": "#6A4BE8"}, {"id": "t3", "name": "Cipher Cats", "short": "CC", "color": "#0E8F82"}, {"id": "t4", "name": "Byte Badgers", "short": "BB", "color": "#9A5B13"}, {"id": "t5", "name": "Router Rhinos", "short": "RR", "color": "#1D4ED8"}, {"id": "t6", "name": "Malware Moles", "short": "MM", "color": "#7A3E9D"}, {"id": "t7", "name": "Data Dolphins", "short": "DD", "color": "#0369A1"}, {"id": "t8", "name": "Logic Llamas", "short": "LL", "color": "#7A6A00"}];
  var ALPH = "ACDEFHJKLMNPQRTUVWXY3479";
  function captureCode(canon, teamId, hints) {
    var h = sha256(canon + "|" + teamId + "|" + hints), n = parseInt(h.slice(0, 8), 16), out = "";
    for (var i = 0; i < 4; i++) { out += ALPH[n % ALPH.length]; n = Math.floor(n / ALPH.length); }
    return out;
  }
  var ZONES = [
    { tier: "training", name: "Training Camp", label: "Training · 50 pts each", sky: "#CDEFFF", art: "camp" },
    { tier: "core", name: "Code Town", label: "Core · 100 pts each", sky: "#E4E0FF", art: "town" },
    { tier: "main", name: "Data Docks", label: "Main · 200 pts each", sky: "#D6F0FF", art: "docks" },
    { tier: "stretch", name: "Phish Lagoon", label: "Stretch · 300 pts each", sky: "#D3F5F1", art: "lagoon" }
  ];

  // ---------- state (this computer only) ----------
  var KEY = "inspectorCTF_y12_team_v1";
  function load() { try { var s = JSON.parse(localStorage.getItem(KEY)); if (s && s.solved) return s; } catch (e) {} return { team: "", name: "", solved: {}, hints: {}, synced: {} }; }
  var S = load();
  function has(id) { return !!(S.solved[id] || S.synced[id]); }
  // ?teams=N (from Mission Control's join link) limits the join screen to the teams in play
  (function () { var m = /[?&]teams=(\d+)/.exec(location.search); if (m) { var n = Math.max(2, Math.min(TEAMS.length, +m[1])); if (S.nteams !== n) { S.nteams = n; try { localStorage.setItem(KEY, JSON.stringify(S)); } catch (e) {} } } })();
  function inPlay() { var n = S.nteams || TEAMS.length; return TEAMS.slice(0, n).concat(TEAMS.slice(n).filter(function (t) { return t.id === S.team; })); }
  function save() { try { localStorage.setItem(KEY, JSON.stringify(S)); } catch (e) {} }
  function team() { for (var i = 0; i < TEAMS.length; i++) if (TEAMS[i].id === S.team) return TEAMS[i]; return null; }
  function byId(id) { for (var i = 0; i < C.length; i++) if (C[i].id === id) return C[i]; }
  if (!S.synced) S.synced = {};
  function solvedCount() { return C.filter(function (c) { return has(c.id); }).length; }
  function countTier(t) { return C.filter(function (c) { return c.tier === t && has(c.id); }).length; }
  function unlocked(c) {
    if (c.tier === "training") return true;
    if (c.tier === "core") return countTier("training") >= 3;
    if (c.tier === "main") return countTier("core") >= 2;
    return countTier("main") >= 2;
  }
  function esc(s) { return String(s).replace(/[&<>"']/g, function (m) { return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[m]; }); }
  function el(tag, attrs, html) { var e = document.createElement(tag); for (var k in attrs || {}) e.setAttribute(k, attrs[k]); if (html != null) e.innerHTML = html; return e; }
  function toast(msg) {
    var t = document.querySelector(".toast") || document.body.appendChild(el("div", { class: "toast", role: "status" }));
    t.textContent = msg; t.classList.add("show"); clearTimeout(t._h); t._h = setTimeout(function () { t.classList.remove("show"); }, 2600);
  }
  // ---------- flat illustrated avatars ----------
  var AVN = 0;
  var PEOPLE = {
    t1: { bg: "#F4B9A7", skin: "#EFC9B0", hair: "#C8501F", style: "quiff", top: "#23213A", ear: "#39C6C0" },
    t2: { bg: "#C9C1F6", skin: "#8D5B3F", hair: "#1E1B1B", style: "afro", top: "#F6C453", glasses: 1 },
    t3: { bg: "#ABE6C6", skin: "#C58A6C", hair: "#5A3413", style: "curly", top: "#1B6E59", ear: "#7BC043", wink: 1 },
    t4: { bg: "#E8B682", skin: "#F3DCCB", hair: "#2B2B2E", style: "bob", top: "#34325A", mouth: "flat" },
    t5: { bg: "#A9C8F5", skin: "#D9A679", hair: "#3A2A1D", style: "short", top: "#D9482B", beard: 1 },
    t6: { bg: "#D9A6E0", skin: "#E6BFA8", hair: "#6B3F1D", style: "long", top: "#23213A" },
    t7: { bg: "#9FDDE6", skin: "#6F4530", hair: "#111111", style: "bun", top: "#8F80E8", ear: "#F6C453" },
    t8: { bg: "#EAD58A", skin: "#F1CFA6", hair: "#8F80E8", style: "quiff", top: "#1B6E59", glasses: 1, mouth: "flat" },
    control: { bg: "#8F80E8", skin: "#E9C2A6", hair: "#FF6FD0", style: "quiff", top: "#23213A", ear: "#39E6F0", headset: 1 },
    dev: { bg: "#ABE6C6", skin: "#D9A679", hair: "#3A2A1D", style: "short", top: "#34325A", glasses: 1 },
    admin: { bg: "#E8B682", skin: "#F3DCCB", hair: "#4A4A4E", style: "bob", top: "#23213A", mouth: "flat" },
    bursar: { bg: "#D97F8F", skin: "#E3B7A7", hair: "#6B3F1D", style: "long", top: "#5A3413" },
    shop: { bg: "#EAD58A", skin: "#8D5B3F", hair: "#1E1B1B", style: "bun", top: "#D9482B", ear: "#ABE6C6" },
    analyst: { bg: "#A9C8F5", skin: "#C58A6C", hair: "#5A3413", style: "curly", top: "#1B6E59", headset: 1 },
    phisher: { bg: "#34325A", skin: "#D8C9BE", hair: "#16152A", style: "hood", top: "#16152A", mouth: "smirk" }
  };
  function avatar(who, size) {
    var o = typeof who === "string" ? (PEOPLE[who] || PEOPLE.control) : who, id = "av" + (++AVN);
    var head = '<path d="M62 86 Q62 46 100 46 Q138 46 138 86 L138 116 Q138 146 100 164 Q62 146 62 116 Z"/>';
    var ears = '<circle cx="61" cy="108" r="9"/><circle cx="139" cy="108" r="9"/>';
    var body = '<path d="M34 200 Q36 162 100 158 Q164 162 166 200 Z"/>';
    var back = "", front = "";
    if (o.style === "quiff") { back = '<path d="M57 100 Q52 44 100 40 Q148 44 143 100 L138 82 Q100 62 62 82 Z"/>'; front = '<path d="M82 46 Q94 28 134 32 L130 44 L143 46 L137 57 L149 61 Q126 84 104 72 Q88 62 82 46 Z"/>'; }
    else if (o.style === "curly") { back = '<circle cx="64" cy="70" r="20"/><circle cx="136" cy="70" r="20"/><circle cx="52" cy="98" r="17"/><circle cx="148" cy="98" r="17"/><circle cx="50" cy="128" r="17"/><circle cx="150" cy="128" r="17"/><circle cx="56" cy="156" r="16"/><circle cx="144" cy="156" r="16"/><path d="M60 80 Q60 34 100 34 Q140 34 140 80 Z"/>'; front = '<path d="M62 88 Q60 44 100 42 Q140 44 138 88 Q130 72 114 72 Q101 72 100 60 Q99 76 82 76 Q68 76 62 88 Z"/>'; }
    else if (o.style === "long") { back = '<path d="M50 176 Q44 58 100 40 Q156 58 150 176 L130 176 L130 90 L70 90 L70 176 Z"/>'; front = '<path d="M63 86 Q70 44 100 42 Q136 46 141 96 Q110 86 84 64 Q76 78 63 86 Z"/>'; }
    else if (o.style === "bob") { back = '<path d="M55 152 Q48 50 100 40 Q152 50 145 152 L132 152 L132 90 L68 90 L68 152 Z"/>'; front = '<path d="M65 84 Q76 40 112 42 Q143 50 147 124 Q120 102 88 68 Q80 80 65 84 Z"/>'; }
    else if (o.style === "short") { front = '<path d="M60 90 Q54 40 100 37 Q146 40 140 90 Q134 66 100 64 Q66 66 60 90 Z"/>'; }
    else if (o.style === "bun") { back = '<circle cx="100" cy="30" r="19"/>'; front = '<path d="M60 90 Q56 42 100 40 Q144 42 140 90 Q132 68 100 62 Q68 68 60 90 Z"/>'; }
    else if (o.style === "afro") { back = '<circle cx="100" cy="76" r="58"/>'; front = '<path d="M63 88 Q66 60 100 60 Q134 60 137 88 Q120 76 100 76 Q80 76 63 88 Z"/>'; }
    else if (o.style === "hood") { back = '<path d="M36 200 Q26 36 100 22 Q174 36 164 200 Z"/>'; front = '<path d="M60 92 Q60 42 100 40 Q140 42 140 92 Q130 60 100 58 Q70 60 60 92 Z"/>'; }
    var half = '<rect x="0" y="0" width="100" height="200" fill="#000" opacity=".1" clip-path="url(#';
    var eyeL = '<rect x="74" y="99" width="19" height="4" rx="1.5"/><circle cx="84" cy="105" r="4.6"/>';
    var eyeR = o.wink ? '<path d="M107 104 L126 100" stroke="#111" stroke-width="4.5" stroke-linecap="round"/>' : '<rect x="107" y="99" width="19" height="4" rx="1.5"/><circle cx="116" cy="105" r="4.6"/>';
    var mouth = o.mouth === "flat" ? '<path d="M93 136 L107 136"' : o.mouth === "smirk" ? '<path d="M90 136 Q102 142 112 132"' : '<path d="M87 132 Q100 147 113 132"';
    var s = '<svg class="av" width="' + size + '" height="' + size + '" viewBox="0 0 200 200" aria-hidden="true"><defs><clipPath id="' + id + 'a">' + body + back + ears + head + '</clipPath><clipPath id="' + id + 'b">' + front + '</clipPath><clipPath id="' + id + 'r"><rect width="200" height="200" rx="44"/></clipPath></defs><g clip-path="url(#' + id + 'r)">' +
      '<rect width="200" height="200" fill="' + o.bg + '"/>' +
      '<g fill="' + o.top + '">' + body + '</g><g fill="' + o.hair + '">' + back + '</g><g fill="' + o.skin + '">' + ears + head + '</g>' + half + id + 'a)"/>' +
      (o.beard ? '<path d="M64 118 Q100 138 136 118 Q136 146 100 164 Q64 146 64 118 Z" fill="' + o.hair + '" opacity=".9"/>' : "") +
      '<g fill="' + (o.style === "hood" ? "#444" : "#5A3413") + '"><rect x="73" y="89" width="21" height="4.5" rx="2.2"/><rect x="106" y="89" width="21" height="4.5" rx="2.2"/></g>' +
      '<g fill="#111">' + eyeL + eyeR + '</g>' + mouth + ' fill="none" stroke="#9B2C1F" stroke-width="5" stroke-linecap="round"/>' +
      '<g fill="' + o.hair + '">' + front + '</g>' + half + id + 'b)"/>' +
      (o.ear ? '<circle cx="60" cy="124" r="7" fill="' + o.ear + '"/><circle cx="140" cy="124" r="7" fill="' + o.ear + '"/>' : "") +
      (o.glasses ? '<g fill="none" stroke="#23213A" stroke-width="3.5"><rect x="69" y="94" width="29" height="20" rx="8"/><rect x="102" y="94" width="29" height="20" rx="8"/></g>' : "") +
      (o.headset ? '<path d="M56 104 Q54 34 100 32 Q146 34 144 104" fill="none" stroke="#23213A" stroke-width="6"/><rect x="48" y="96" width="14" height="26" rx="6" fill="#23213A"/><rect x="138" y="96" width="14" height="26" rx="6" fill="#23213A"/><path d="M55 122 Q58 146 84 146" fill="none" stroke="#23213A" stroke-width="4"/><circle cx="86" cy="146" r="5" fill="#D9482B"/>' : "") +
      '</g></svg>';
    return s;
  }
  function byte(size) { var t = team(); return avatar(t ? t.id : "control", size); }

  // ---------- top bar (both pages) ----------
  function drawBar() {
    var t = team(), b = document.getElementById("teambar");
    if (!b) return;
    b.innerHTML = t ? avatar(t.id, 36) + '<span class="tchip" style="background:' + t.color + '">' + esc(t.short) + '</span><span class="tname">' + esc(t.name) + '</span><span class="who">' + esc(S.name) + '</span><span class="flags">' + solvedCount() + " / " + C.length + " flags</span>" : "";
  }

  // ---------- join team ----------
  function joinModal(force) {
    if (team() && S.name && !force) return;
    var o = el("div", { class: "overlay" });
    var picked = S.team;
    o.innerHTML = '<form class="card modal" autocomplete="off"><div class="byte-row">' + avatar("control", 84) + '<div class="bubble">Mission Control here. Find your name on the board, then pick your team.</div></div>' +
      '<h2>Join your team</h2><div class="teamgrid">' + inPlay().map(function (t) {
        return '<button type="button" class="teambtn' + (t.id === picked ? " on" : "") + '" data-t="' + t.id + '">' + avatar(t.id, 84) + esc(t.name) + "</button>";
      }).join("") + '</div><div class="field"><label for="nm">Your first name (as on the register)</label><input id="nm" maxlength="30" placeholder="e.g. Sam or Sam K" value="' + esc(S.name) + '" required></div>' +
      '<p class="err" id="joinerr"></p><button class="btn coral" type="submit" style="width:100%">Start the mission</button>' + (force ? '<button class="btn small" type="button" id="cancel" style="width:100%;margin-top:8px">Cancel</button>' : "") + "</form>";
    document.body.appendChild(o);
    o.querySelectorAll("[data-t]").forEach(function (b) {
      b.addEventListener("click", function () { picked = b.dataset.t; o.querySelectorAll("[data-t]").forEach(function (x) { x.classList.toggle("on", x === b); }); });
    });
    var c = o.querySelector("#cancel"); if (c) c.addEventListener("click", function () { o.remove(); });
    o.querySelector("form").addEventListener("submit", function (e) {
      e.preventDefault();
      var nm = o.querySelector("#nm").value.trim();
      if (!picked) { o.querySelector("#joinerr").textContent = "Pick your team first."; return; }
      if (!nm) { o.querySelector("#joinerr").textContent = "Type your first name."; return; }
      if (S.team && S.team !== picked && solvedCount()) {
        // codes are team-specific: recompute them for the new team
        Object.keys(S.solved).forEach(function (id) { var s = S.solved[id]; s.code = captureCode(s.canon, picked, s.hints); });
      }
      if (S.team && S.team !== picked) S.synced = {};
      S.team = picked; S.name = nm.slice(0, 30); save(); o.remove(); drawBar();
      if (document.getElementById("map")) renderHub(); else if (document.body.dataset.challenge) renderChallenge(document.body.dataset.challenge);
    });
  }

  // ---------- flag checking ----------
  function check(input, current) {
    var raw = String(input || "").trim();
    if (!raw) return { kind: "empty" };
    var tries = [raw.toLowerCase()];
    if (!/^cyber\{/i.test(raw)) tries.push("cyber{" + raw.toLowerCase().replace(/[{}]/g, "") + "}");
    for (var t = 0; t < tries.length; t++) {
      var h = sha256(tries[t]);
      if (DECOYS.indexOf(h) >= 0) return { kind: "decoy" };
      for (var i = 0; i < C.length; i++) if (C[i].hash === h) return { kind: C[i].id === current ? "correct" : "other", c: C[i], canon: tries[t] };
    }
    return { kind: "wrong" };
  }

  // ---------- challenge page ----------
  function renderChallenge(id) {
    var c = byId(id), host = document.getElementById("ctf-panel");
    if (!c || !host) return;
    var note = document.getElementById("locknote");
    if (note) note.classList.toggle("hidden", unlocked(c));
    host.innerHTML = "";
    var left = el("div", { class: "card pad" }), right = el("div", { class: "card pad" });
    host.appendChild(left); host.appendChild(right);

    function drawLeft() {
      var sol = S.solved[c.id], t = team();
      if (sol) {
        left.className = "card pad capture";
        left.innerHTML = '<div class="caplabel">FLAG CAPTURED · CHALLENGE ' + c.n + '</div><h2>Call Mission Control!</h2><p>Put your hand up and read this code to your teacher. It only works for <b>' + esc(t ? t.name : "your team") + "</b>.</p>" +
          '<div class="code" aria-label="Capture code ' + sol.code.split("").join(" ") + '">' + sol.code.split("").map(function (ch) { return "<span>" + ch + "</span>"; }).join("") + "</div>" +
          '<p class="small">Hints used on this computer: ' + sol.hints + ". Your teacher also needs to hear <b>how</b> you found it.</p>" +
          '<div class="lesson"><h3>What did you learn?</h3>' + c.lesson.map(function (p) { return "<p>" + esc(p) + "</p>"; }).join("") + "</div>";
        var next = C[C.indexOf(c) + 1], row = el("div", { class: "row" });
        row.appendChild(el("a", { class: "btn gold", href: next ? next.url : "index.html" }, next ? "Next challenge →" : "Back to the Mission Map"));
        if (next) row.appendChild(el("a", { class: "btn", href: "index.html" }, "Mission Map"));
        left.appendChild(row);
        return;
      }
      if (S.synced[c.id]) {
        left.className = "card pad";
        left.innerHTML = '<div class="caplabel" style="background:var(--teal-bg)">CAPTURED BY YOUR TEAM</div><h2>Your team already has this flag</h2><p>The teammate who found it calls the code in to Mission Control. You don\'t need a code for this one.</p>' +
          '<div class="lesson" style="border:3px solid var(--ink)"><h3>What did you learn?</h3>' + c.lesson.map(function (p) { return "<p>" + esc(p) + "</p>"; }).join("") + "</div>";
        var nx = C[C.indexOf(c) + 1], rw = el("div", { class: "row" });
        rw.appendChild(el("a", { class: "btn gold", href: nx ? nx.url : "index.html" }, nx ? "Next challenge →" : "Back to the Mission Map"));
        if (nx) rw.appendChild(el("a", { class: "btn", href: "index.html" }, "Mission Map"));
        left.appendChild(rw);
        return;
      }
      left.className = "card pad";
      left.innerHTML = "<h2>Found the flag?</h2>";
      var f = el("form", { class: "submit", autocomplete: "off" });
      f.innerHTML = '<label class="sr" for="flagin">Flag</label><input id="flagin" type="text" placeholder="CYBER{...}" spellcheck="false"><button class="btn coral" type="submit">Check it</button>';
      var fb = el("div", { class: "fb", "aria-live": "polite" });
      left.appendChild(f); left.appendChild(fb);
      left.appendChild(el("p", { class: "small" }, "Flags look like <code>CYBER{some_text}</code>. Some missions plant decoys. When it's right, you'll get a <b>capture code</b> for your teacher."));
      f.addEventListener("submit", function (e) {
        e.preventDefault();
        if (!team()) { joinModal(); return; }
        var r = check(f.querySelector("input").value, c.id);
        if (r.kind === "correct") {
          askWho(c, function (mine) {
            if (mine) {
              var hints = S.hints[c.id] || 0;
              S.solved[c.id] = { canon: r.canon, hints: hints, code: captureCode(r.canon, S.team, hints), at: Date.now() };
              save(); drawBar(); drawLeft(); drawRight(); toast("FLAG CAPTURED! Read your code to Mission Control.");
            } else {
              S.synced[c.id] = { at: Date.now() }; save(); drawBar(); drawLeft(); drawRight(); toast("Caught up with your team.");
            }
          });
        } else if (r.kind === "other") { fb.className = "fb meh"; fb.textContent = "That's a real flag, but it belongs to Challenge " + r.c.n + " (" + r.c.title + "). Enter it there!"; }
        else if (r.kind === "decoy") { fb.className = "fb meh"; fb.textContent = "Decoy flag! Someone planted that to fool you. Look closer."; }
        else if (r.kind === "empty") { fb.className = "fb bad"; fb.textContent = "Type or paste a flag first."; }
        else { fb.className = "fb bad"; fb.textContent = "Not a flag. Check your spelling, or copy and paste it exactly."; }
      });
    }
    function drawRight() {
      var n = S.hints[c.id] || 0, sol = !!S.solved[c.id];
      right.innerHTML = '<h2>Hints</h2><p class="small">Each hint you open uses one of your <b>team\'s 4 hint tokens</b>. After that, hints cost 50 points. Your capture code tells your teacher how many you used.</p>';
      c.hints.forEach(function (h, i) {
        var box = el("div", { class: "hint" });
        if (i < n) box.appendChild(el("div", { class: "txt" }, "<b>Hint " + (i + 1) + ":</b> " + esc(h)));
        else if (i === n) {
          var b = el("button", { class: "btn small", type: "button" }, sol ? "Show hint " + (i + 1) + " (free now)" : "Use a token for hint " + (i + 1));
          b.addEventListener("click", function () { S.hints[c.id] = n + 1; save(); drawRight(); });
          box.appendChild(b);
        } else box.appendChild(el("button", { class: "btn small", type: "button", disabled: "" }, "Hint " + (i + 1) + " (open hint " + i + " first)"));
        right.appendChild(box);
      });
    }
    drawLeft(); drawRight(); drawBar();
  }

  // ---------- catch up with my team ----------
  function askWho(c, cb) {
    var o = el("div", { class: "overlay" });
    o.innerHTML = '<div class="card modal" role="dialog" aria-label="Who found this flag?"><div class="byte-row">' + byte(70, "happy") + '<div class="bubble">That\'s the real flag for Challenge ' + c.n + "!</div></div><h2>Who found it?</h2>" +
      '<p style="font-weight:700">Only the person who found the flag gets a capture code. If a teammate told you, catch up instead: it unlocks the same challenges.</p>' +
      '<div class="row"><button class="btn coral" type="button" data-w="me">I found it</button><button class="btn" type="button" data-w="team">A teammate told me</button></div></div>';
    document.body.appendChild(o);
    o.querySelector('[data-w="me"]').focus();
    o.addEventListener("click", function (e) { var b = e.target.closest("[data-w]"); if (!b) return; o.remove(); cb(b.dataset.w === "me"); });
  }
  function zoneReached() { var z = ZONES.filter(function (zz) { return unlocked(C.filter(function (c) { return c.tier === zz.tier; })[0]); }); return z[z.length - 1].name; }
  function catchUp(raw) {
    if (!team()) { joinModal(); return; }
    var r = check(raw, null), fb = document.getElementById("cufb");
    if (r.kind === "empty") { fb.className = "fb bad"; fb.textContent = "Type the flag your teammate found."; return; }
    if (r.kind === "decoy") { fb.className = "fb meh"; fb.textContent = "That's a decoy flag! Ask your teammate to check it."; return; }
    if (r.kind === "wrong") { fb.className = "fb bad"; fb.textContent = "Not a real flag. Check the spelling with your teammate."; return; }
    if (has(r.c.id)) { fb.className = "fb meh"; fb.textContent = "You already have Challenge " + r.c.n + " (" + r.c.title + ")."; return; }
    var before = zoneReached();
    S.synced[r.c.id] = { at: Date.now() }; save();
    renderHub();
    fb = document.getElementById("cufb"); var after = zoneReached();
    fb.className = "fb"; fb.style.color = "var(--teal)";
    fb.textContent = "Caught up: Challenge " + r.c.n + " (" + r.c.title + ")." + (after !== before ? " " + after + " is now open!" : "");
  }

  // ---------- hub ----------
  function zoneArt(a) {
    var open = '<svg viewBox="0 0 400 132" preserveAspectRatio="xMidYMax slice" aria-hidden="true">';
    if (a === "camp") return open + '<circle cx="330" cy="36" r="20" fill="#F6C453"/><rect y="104" width="400" height="28" fill="#7FCFA3"/><path d="M110 108 L170 30 L230 108 Z" fill="#D9482B"/><path d="M110 108 L170 30 L170 108 Z" fill="#000" opacity=".12"/><path d="M158 108 L170 70 L182 108 Z" fill="#23213A"/><rect x="268" y="40" width="5" height="68" fill="#23213A"/><path d="M273 42 L312 54 L273 66 Z" fill="#8F80E8"/></svg>';
    if (a === "town") return open + '<rect y="112" width="400" height="20" fill="#B9B4E6"/><rect x="60" y="48" width="62" height="64" rx="8" fill="#8F80E8"/><rect x="60" y="48" width="31" height="64" fill="#000" opacity=".1"/><rect x="132" y="22" width="72" height="90" rx="8" fill="#F6C453"/><rect x="132" y="22" width="36" height="90" fill="#000" opacity=".1"/><rect x="214" y="60" width="58" height="52" rx="8" fill="#D97F8F"/><rect x="214" y="60" width="29" height="52" fill="#000" opacity=".1"/><rect x="282" y="36" width="66" height="76" rx="8" fill="#ABE6C6"/><rect x="282" y="36" width="33" height="76" fill="#000" opacity=".1"/><text x="146" y="66" font-family="monospace" font-weight="700" font-size="24" fill="#23213A">{ }</text><rect x="296" y="52" width="14" height="14" rx="3" fill="#fff"/><rect x="320" y="52" width="14" height="14" rx="3" fill="#fff"/><rect x="74" y="64" width="14" height="14" rx="3" fill="#fff"/></svg>';
    if (a === "docks") return open + '<rect y="98" width="400" height="34" fill="#5BA7E0"/><path d="M60 80 L196 80 L180 108 L76 108 Z" fill="#D9482B"/><path d="M60 80 L128 80 L128 108 L76 108 Z" fill="#000" opacity=".12"/><rect x="84" y="52" width="32" height="28" rx="5" fill="#F6C453"/><rect x="120" y="52" width="32" height="28" rx="5" fill="#ABE6C6"/><rect x="102" y="24" width="32" height="28" rx="5" fill="#8F80E8"/><rect x="262" y="34" width="84" height="68" rx="12" fill="#23213A"/><circle cx="280" cy="52" r="6" fill="#ABE6C6"/><rect x="276" y="68" width="56" height="5" rx="2" fill="#ABE6C6"/><rect x="276" y="80" width="38" height="5" rx="2" fill="#8F80E8"/></svg>';
    return open + '<rect y="86" width="400" height="46" fill="#2E9C97"/><path d="M0 90 Q50 80 100 90 T200 90 T300 90 T400 90" fill="none" stroke="#fff" stroke-width="4" opacity=".7"/><rect x="208" y="0" width="3" height="70" fill="#23213A"/><rect x="186" y="56" width="48" height="32" rx="6" fill="#fff"/><path d="M186 62 L210 76 L234 62" fill="none" stroke="#D97F8F" stroke-width="4"/><path d="M86 112 Q110 96 134 112 Q110 128 86 112 Z" fill="#F6C453"/><path d="M134 112 L150 102 L150 122 Z" fill="#F6C453"/><circle cx="100" cy="110" r="3" fill="#23213A"/><circle cx="330" cy="34" r="18" fill="#F8DFE3"/></svg>';
  }
  function renderHub() {
    drawBar();
    var hb = document.getElementById("hubbyte"), t = team();
    if (hb) hb.innerHTML = byte(70, solvedCount() ? "happy" : "") + '<div class="bubble">' + (t ? "Go " + esc(t.name) + "! " + (solvedCount() ? solvedCount() + (solvedCount() === 1 ? " flag" : " flags") + " so far. Keep going!" : "Warm up in Training Camp.") : "Join a team to start.") + "</div>";
    var map = document.getElementById("map");
    map.innerHTML = ZONES.map(function (z) {
      var list = C.filter(function (c) { return c.tier === z.tier; });
      var locked = !unlocked(list[0]);
      return '<div class="card zone"><div class="zart" style="background:' + z.sky + '">' + zoneArt(z.art) + '<span class="ztag">' + z.label + "</span>" +
        (locked ? '<div class="zlock"><span>' + (z.tier === "core" ? "Capture 3 Training Camp flags" : z.tier === "main" ? "Capture 2 Code Town flags" : "Capture 2 Data Docks flags") + "</span></div>" : "") + '</div><div class="zbody"><h2>' + z.name + "</h2>" +
        list.map(function (c) {
          var s = S.solved[c.id], sy = !s && S.synced[c.id];
          return '<a class="stop' + (s || sy ? " done" : "") + (locked ? " locked" : "") + '" href="' + c.url + '"' + (locked ? ' tabindex="-1" aria-disabled="true"' : "") + '><span class="dot">' + (s || sy ? "✓" : c.n) + '</span><span class="st">' + esc(c.title) + '</span><span class="pts">' + (s ? '<b class="mono">' + s.code + "</b>" : sy ? "team" : c.pts + " pts") + "</span></a>";
        }).join("") + "</div></div>";
    }).join("");
    var codes = document.getElementById("mycodes");
    var solved = C.filter(function (c) { return S.solved[c.id]; });
    codes.innerHTML = solved.length ? solved.map(function (c) { return '<div class="mc"><span>' + c.n + ". " + esc(c.title) + '</span><b class="mono">' + S.solved[c.id].code + "</b></div>"; }).join("") : '<p class="small">No capture codes yet. Codes for flags you find yourself are kept here.</p>';
  }

  document.addEventListener("DOMContentLoaded", function () {
    var sw = document.getElementById("switchteam");
    if (sw) sw.addEventListener("click", function () { joinModal(true); });
    var cu = document.getElementById("catchup");
    if (cu) cu.addEventListener("submit", function (e) { e.preventDefault(); var i = document.getElementById("cuin"); catchUp(i.value); i.value = ""; });
    var id = document.body.dataset.challenge;
    if (id) renderChallenge(id); else if (document.getElementById("map")) renderHub();
    document.querySelectorAll("[data-avatar]").forEach(function (n) { n.innerHTML = avatar(n.dataset.avatar, +n.dataset.size || 140) + (n.dataset.cap ? "<div>" + esc(n.dataset.cap) + "</div>" : ""); });
    var crew = document.getElementById("crew"); if (crew) crew.innerHTML = inPlay().map(function (t) { return avatar(t.id, 58); }).join("");
    document.querySelectorAll(".codeblock").forEach(function (cb) { var b = el("button", { type: "button" }, "Copy"); b.addEventListener("click", function () { var t = cb.querySelector("pre").textContent; if (navigator.clipboard) navigator.clipboard.writeText(t).then(function () { toast("Copied."); }, function () { toast("Select the code and copy it."); }); else toast("Select the code and copy it."); }); cb.appendChild(b); });
    var lang = "cs"; try { lang = localStorage.getItem("inspectorCTF_lang") || "cs"; } catch (e) {}
    function setLang(l) { document.querySelectorAll(".codeblock[data-lang]").forEach(function (n) { n.classList.toggle("hidden", n.dataset.lang !== l); }); document.querySelectorAll(".langtabs button").forEach(function (x) { x.classList.toggle("on", x.dataset.lang === l); }); try { localStorage.setItem("inspectorCTF_lang", l); } catch (e) {} }
    if (document.querySelector(".langtabs")) { document.querySelectorAll(".langtabs button").forEach(function (x) { x.addEventListener("click", function () { setLang(x.dataset.lang); }); }); setLang(lang); }
    drawBar(); joinModal(false);
  });
})();
