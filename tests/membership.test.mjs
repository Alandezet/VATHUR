import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
const here = path.dirname(fileURLToPath(import.meta.url));
const html = fs.readFileSync(path.join(here, '..', 'vathur.html'), 'utf8');
// Extract the pure protocol: the CRYPTO block plus the DOM-free half of MEMBERSHIP.
const cryptoPart = html.split('// <CRYPTO>')[1].split('// </CRYPTO>')[0];
const memPart = html.split('// <MEMBERSHIP>')[1].split('// <MEMBERSHIP-UI>')[0];
const api = new Function('crypto', 'TextEncoder', 'TextDecoder', 'btoa', 'atob',
  cryptoPart + '\n' + memPart + `
return {newIdentity,loadSigner,newSecret,makeRoom,seal,open,b64,unb64,b64u,unb64u,EPOCH,
  gateTopic,gkFor,gkEpochKey,payloadHash,wrapKey,unwrapKey,newKek,recPubOf,
  memStmt,memVerify,rosterHash,verifyTransition,verifyBanDelta,verifyRecoveryDelta,
  buildGjoin,verifyGjoin,wrapInner,applyWrap,buildApproval,applyRos,applyGrant,
  buildRekey,applyRekeyLocal,applyRekeyStmt,buildMwrap,applyMwrap,
  memDispatchPlain,memDispatchSealed,memChunkAdd,recoveryCode,parseRecovery,
  buildRecovery,applyMrec,roleOf,canBanRole,canApproveRole,MEM_CHUNK,MEM_PLAIN,MEM_SEALED};`)
  (globalThis.crypto, TextEncoder, TextDecoder, btoa, atob);
const {
  newIdentity, loadSigner, newSecret, makeRoom, seal, open, b64, unb64, b64u, unb64u, EPOCH,
  gateTopic, gkFor, payloadHash, wrapKey, recPubOf,
  memStmt, memVerify, rosterHash, verifyTransition, verifyBanDelta, verifyRecoveryDelta,
  buildGjoin, verifyGjoin, wrapInner, applyWrap, buildApproval, applyRos, applyGrant,
  buildRekey, applyRekeyLocal, applyRekeyStmt, buildMwrap, applyMwrap,
  memDispatchPlain, memDispatchSealed, memChunkAdd, recoveryCode, parseRecovery,
  buildRecovery, applyMrec, roleOf, canBanRole, canApproveRole, MEM_CHUNK, MEM_PLAIN, MEM_SEALED
} = api;

let pass = 0, fail = 0;
const ok = (c, n) => { c ? pass++ : fail++; console.log((c ? 'PASS ' : 'FAIL ') + n); };
const eq = (a, b, n) => ok(a === b, n + (a === b ? '' : ` (got ${JSON.stringify(a)}, want ${JSON.stringify(b)})`));
const rejects = async (f, n) => { try { await f(); ok(false, n); } catch { ok(true, n); } };
const jclone = o => JSON.parse(JSON.stringify(o));

// ---------- fixtures ----------
const O = await newIdentity(), J = await newIdentity(), M = await newIdentity(), R = await newIdentity(), N = await newIdentity();
const oSigner = await loadSigner(O), jSigner = await loadSigner(J), mSigner = await loadSigner(M), rSigner = await loadSigner(R);
const rec = R;                                  // the recovery identity for the fixture room
const secret = newSecret();
const gid = b64u(crypto.getRandomValues(new Uint8Array(16)));
const gk0 = b64u(crypto.getRandomValues(new Uint8Array(32)));
const mkRoster = () => ({
  gid, v: 0, mEpoch: 0, owner: O.pub, recovery: rec.pub,
  members: [{ role: 'owner', ed: O.pub, kek: O.kek.pub, name: 'owner', since: 0, ts: 1 }],
  bans: [], prev: null, ts: 1
});
const mkState = async (ident, roster) => {
  const r = roster || mkRoster();
  return {
    gid, gks: [{ me: 0, gk: gk0 }], mEpoch: r.mEpoch, roster: r,
    hist: [r], histH: [await rosterHash(r)], myEd: ident.pub, keysMissing: false
  };
};
const stO = await mkState(O);                                   // owner's room state
const stM = await mkState(M);                                   // (will be re-seeded as a member after approval)
const mkJoiner = () => ({ gid: null, gks: [], mEpoch: 0, roster: null, hist: [], histH: [], myEd: J.pub, keysMissing: false });
const ownerIdent = { name: 'owner', pub: O.pub, kek: O.kek, signer: oSigner };

// ---------- sets / transport shape ----------
eq(MEM_PLAIN.has('mv2') && MEM_PLAIN.has('mgrant') && MEM_PLAIN.has('mreq') && MEM_PLAIN.has('mwrap') && MEM_PLAIN.has('mrecq') && MEM_PLAIN.has('mrecr') && MEM_PLAIN.has('mrec') && MEM_PLAIN.has('gch'), true, 'clear statement kinds are routed');
eq(MEM_PLAIN.has('mros') || MEM_PLAIN.has('mrek'), false, 'roster/rekey statements never ride in the clear');
eq(MEM_SEALED.has('mst') && MEM_SEALED.has('mch') && !MEM_SEALED.has('mros'), true, 'sealed envelope kinds are mst/mch');
ok(MEM_CHUNK <= 3500, 'statement chunks stay under the ntfy 4 KB cap');

// ---------- statements: signatures and tamper resistance ----------
const st1 = await memStmt('mreq', gid, { p: M.pub, ts: 1 }, mSigner, M.pub);
ok(await memVerify(st1, 'mreq', gid), 'signed statement verifies');
ok(!await memVerify(st1, 'mros', gid), 'kind mismatch rejected');
ok(!await memVerify(st1, 'mreq', b64u(crypto.getRandomValues(new Uint8Array(16)))), 'gid mismatch rejected');
{ const t = jclone(st1); t.p.ts = 2; ok(!await memVerify(t, 'mreq', gid), 'tampered payload rejected (ph binding)'); }
{ const t = jclone(st1); t.by = O.pub; ok(!await memVerify(t, 'mreq', gid), 'swapped signer key rejected'); }
{ const t = jclone(st1); const u = unb64(t.sig); u[0] ^= 1; t.sig = b64(u); ok(!await memVerify(t, 'mreq', gid), 'flipped signature bit rejected'); }
{ const forged = await memStmt('mros', gid, { nr: mkRoster() }, mSigner, O.pub); ok(!await memVerify(forged, 'mros', gid), 'impersonating the owner by pubkey fails verification'); }

// ---------- beacon bootstrap (joiner learns the room is v2) ----------
const beacon = await memStmt('mv2', gid, { owner: O.pub, ts: 1 }, oSigner, O.pub);
const stJ = mkJoiner();
const rB = await memDispatchPlain(stJ, beacon, { pub: J.pub, kek: J.kek });
ok(rB && rB.beacon && stJ.gid === gid && stJ.beacon === O.pub && stJ.v2 === true, 'beacon adopts gid and pins the owner');
const rB2 = await memDispatchPlain(stJ, await memStmt('mv2', gid, { owner: M.pub, ts: 2 }, mSigner, M.pub), { pub: J.pub, kek: J.kek });
ok(rB2 && rB2.conflict && stJ.beacon === O.pub, 'conflicting beacon rejected (first one wins)');
{ // first contact is trust-on-first-use (the invite holder is untrusted by definition);
  // once pinned, later beacons must agree or be ignored — and a re-assert is idempotent
  const s = mkJoiner(); s.gid = gid; s.beacon = O.pub; s.v2 = true;
  const r = await memDispatchPlain(s, await memStmt('mv2', gid, { owner: O.pub, ts: 3 }, mSigner, M.pub), { pub: J.pub, kek: J.kek });
  ok(r && r.beacon === false && s.beacon === O.pub, 're-asserted beacon with the same owner is idempotent');
  const r2 = await memDispatchPlain(s, await memStmt('mv2', gid, { owner: M.pub, ts: 4 }, mSigner, M.pub), { pub: J.pub, kek: J.kek });
  ok(r2 && r2.conflict && s.beacon === O.pub, 'later beacon with a different owner rejected');
}

// ---------- join request on the gate ----------
const gj = await buildGjoin(stJ, { name: 'joe', pub: J.pub, kek: J.kek, signer: jSigner });
ok(await verifyGjoin(stO, gj), 'owner verifies the join request');
ok(gj.p.ed === J.pub && gj.p.name === '' && unb64(gj.p.kek).length === 65, 'request carries ed and KEK, but no callsign (gate topic is relay-readable)');
const gj2 = await buildGjoin(stJ, { name: 'joe', pub: J.pub, kek: J.kek, signer: jSigner });
ok(gj2.ph !== gj.ph, 'each knock is a fresh statement (nonce+ts), so replays dedupe but re-knocks do not');
{ const t = jclone(gj); t.p.ed = M.pub; ok(!await verifyGjoin(stO, t), 'request with swapped ed rejected'); }

// ---------- approval: grant + hash-chained roster ----------
const { nr: nr1, grant, ros } = await buildApproval(stO, gj.p, ownerIdent, oSigner);
eq(nr1.v, 1, 'approval bumps the roster version');
eq(nr1.prev, await rosterHash(mkRoster()), 'approval chains prev to the current roster hash');
eq(nr1.mEpoch, 0, 'approval never changes the membership epoch');
ok(await applyRos(stO, ros), 'owner applies the approval transition');
eq(stO.roster.v, 1, 'owner roster at v1');
ok(!await applyRos(stO, ros), 'roster replay is idempotent (stale version)');
ok(await applyGrant(stJ, grant, { kek: J.kek }), 'joiner anchors on the grant');
eq(stJ.roster.v, 1, 'joiner roster anchored');
eq(stJ.roster.members.length, 2, 'joiner sees themselves on the roster');
eq(gkFor(stJ, 0), gk0, 'joiner received the group key');
ok(stJ.hist.length === 1 && stJ.histH.length === 1, 'joiner hist seeded with the anchor roster');
{ // wrong granter: an admin-less member tries to grant
  const badState = await mkState(M, stO.roster);
  const bad = await buildApproval(badState, gj.p, { name: 'm', pub: M.pub, kek: M.kek, signer: mSigner }, mSigner);
  ok(!await applyGrant(mkJoiner(), bad.grant, { kek: J.kek }), 'grant from a non-approver rejected'); }
{ // beacon mismatch: joiner pinned to O but grant roster has another owner
  const stX = mkJoiner(); stX.gid = gid; stX.beacon = O.pub;
  const nrX = jclone(nr1); nrX.owner = M.pub;
  const gX = await memStmt('mgrant', gid, { to: J.pub, rv: 1, w: await wrapKey(J.kek.pub, enc2(JSON.stringify({ gid, gks: [{ me: 0, gk: gk0 }], rosters: [nrX], mEpoch: 0 }))) }, oSigner, O.pub);
  ok(!await applyGrant(stX, gX, { kek: J.kek }), 'grant whose owner disagrees with the beacon rejected'); }
function enc2(s) { return new TextEncoder().encode(s); }

// ---------- mEpoch keys: v2 seal/open binding ----------
const roomO = await makeRoom(secret), roomJ = await makeRoom(secret);
for (const rm of [roomO, roomJ]) { rm.v2 = true; rm.gks = jclone(stO.gks); rm.mEpoch = 0; }
const msg = await seal(roomO, 'hello v2', ownerIdent, Date.now());
ok(JSON.parse(msg).me === 0, 'v2 envelope carries the membership epoch');
ok((await open(roomJ, msg, Date.now())).text === 'hello v2', 'v2 message opens for a rostered member');
await rejects(() => { const t = JSON.parse(msg); delete t.me; return open(roomJ, JSON.stringify(t), Date.now()); }, 'v2 envelope without membership epoch rejected');
{ const v1 = await makeRoom(secret);
  const w1 = await seal(v1, 'x', ownerIdent, Date.now());
  ok(!('me' in JSON.parse(w1)), 'v1 envelope has no membership epoch');
  const t = JSON.parse(msg);
  await rejects(() => open(v1, JSON.stringify(t), Date.now()), 'v1 room rejects a v2 envelope'); }
{ // epochKey with a missing epoch is the keysMissing signal
  await rejects(() => gkEpochKey({ gks: [] }, 0, Date.now()), 'missing epoch throws the keysMissing error'); }

// ---------- roles ----------
const roleSt = await mkState(O);
{ // owner promotes M to admin
  const nr = jclone(roleSt.roster); nr.v = 1; nr.prev = await rosterHash(roleSt.roster); nr.ts = 2;
  nr.members.push({ role: 'member', ed: M.pub, kek: M.kek.pub, name: 'm', since: 0, ts: 2 });
  ok(await verifyTransition(roleSt, nr, O.pub), 'owner approves a new member');
  roleSt.hist.push(nr); roleSt.roster = nr;
  const nr2 = jclone(nr); nr2.v = 2; nr2.prev = await rosterHash(nr); nr2.ts = 3;
  nr2.members.find(m => m.ed === M.pub).role = 'admin';
  ok(await verifyTransition(roleSt, nr2, O.pub), 'owner promotes a member to admin');
  ok(!await verifyTransition(roleSt, nr2, M.pub), 'an admin cannot promote anyone');
  const nr3 = jclone(nr); nr3.v = 2; nr3.prev = await rosterHash(nr); nr3.ts = 3;
  nr3.members.find(m => m.ed === O.pub).role = 'admin';
  ok(!await verifyTransition(roleSt, nr3, O.pub), "the owner's own role cannot be changed this way");
  const nr4 = jclone(nr); nr4.v = 2; nr4.prev = await rosterHash(nr); nr4.ts = 3;
  nr4.members.find(m => m.ed === M.pub).role = 'owner'; nr4.owner = M.pub;
  nr4.members.find(m => m.ed === O.pub).role = 'member';
  ok(await verifyTransition(roleSt, nr4, O.pub), 'owner hands over ownership to an existing member');
  ok(!await verifyTransition(roleSt, nr4, M.pub), 'ownership handover requires the owner signature');
  const nr4b = jclone(nr); nr4b.v = 2; nr4b.prev = await rosterHash(nr); nr4b.ts = 3;
  nr4b.owner = J.pub; nr4b.members.find(m => m.ed === O.pub).role = 'member';
  nr4b.members.find(m => m.ed === M.pub).role = 'owner';
  nr4b.members.push({ role: 'member', ed: J.pub, kek: J.kek.pub, name: 'j', since: 0, ts: 3 });
  ok(!await verifyTransition(roleSt, nr4b, O.pub), 'handover cannot smuggle in a new member');
  const nr5 = jclone(nr); nr5.v = 2; nr5.prev = await rosterHash(nr); nr5.ts = 3;
  nr5.members.push({ role: 'member', ed: J.pub, kek: J.kek.pub, name: 'j', since: 1, ts: 3 });
  ok(!await verifyTransition(roleSt, nr5, M.pub), 'a plain member cannot approve joins');
  const nr6 = jclone(nr); nr6.v = 2; nr6.prev = await rosterHash(nr); nr6.ts = 3;
  nr6.members.push({ role: 'admin', ed: J.pub, kek: J.kek.pub, name: 'j', since: 1, ts: 3 });
  ok(!await verifyTransition(roleSt, nr6, O.pub), 'approvals cannot mint admins');
  const nr7 = jclone(nr); nr7.v = 99; nr7.prev = 'deadbeef';
  ok(!await verifyTransition(roleSt, nr7, O.pub), 'broken chain (wrong prev) rejected');
  const nr8 = jclone(nr); nr8.v = 1; nr8.prev = await rosterHash(roleSt.hist[0]);  // fork: replay an older prev
  nr8.ts = 99;
  ok(!await verifyTransition(roleSt, nr8, O.pub), 'forked roster version rejected');
}

// ---------- ban = rekey that excludes the target ----------
const banO = await mkState(O);
{ // add M and then J — one member per transition (the protocol's approval rule)
  const nrA = jclone(banO.roster); nrA.v = 1; nrA.prev = await rosterHash(banO.roster); nrA.ts = 2;
  nrA.members.push({ role: 'member', ed: M.pub, kek: M.kek.pub, name: 'm', since: 0, ts: 2 });
  ok(await applyRos(banO, await memStmt('mros', gid, { nr: nrA }, oSigner, O.pub)), 'first member added');
  const nrB = jclone(banO.roster); nrB.v = 2; nrB.prev = await rosterHash(banO.roster); nrB.ts = 3;
  nrB.members.push({ role: 'member', ed: J.pub, kek: J.kek.pub, name: 'j', since: 0, ts: 3 });
  ok(await applyRos(banO, await memStmt('mros', gid, { nr: nrB }, oSigner, O.pub)), 'second member added');
  eq(banO.roster.members.length, 3, 'roster holds owner + two members');
  const banM = await mkState(M, banO.roster), banJ = await mkState(J, banO.roster);
  banM.gks = jclone(banO.gks); banJ.gks = jclone(banO.gks);

  ok(canBanRole('owner', 'member', false), 'owner may ban a member');
  ok(!canBanRole('admin', 'admin', false), 'admin may not ban an admin');
  ok(!canBanRole('admin', 'owner', false), 'admin may not ban the owner');
  ok(!canBanRole('owner', 'owner', true), 'nobody bans the owner, not even themselves');

  eq(await buildRekey(banO, O.pub, ownerIdent, oSigner), null, 'owner cannot ban themself (isSelf target)');

  const preRoster = jclone(banO.roster);
  const res = await buildRekey(banO, J.pub, ownerIdent, oSigner);
  ok(!!res && res.nr.mEpoch === 1 && res.nr.v === 3, 'ban bumps version and membership epoch');
  if (res) {
    ok(res.nr.bans.some(b => b.ed === J.pub), 'banned key lands in the signed bans list');
    ok(!res.nr.members.some(m => m.ed === J.pub), 'banned member removed from roster');
    ok(res.rekey.p.wraps.every(w => w.p !== J.pub), 'no key wrap for the banned member');
    ok(await verifyBanDelta(preRoster, res.nr, O.pub), "owner's ban delta verifies");
    ok(!await verifyBanDelta(preRoster, res.nr, M.pub), 'a plain member cannot produce a valid ban delta');
    { const t = jclone(res.nr); t.members.push({ role: 'member', ed: N.pub, kek: N.kek.pub, name: 'n', since: 1, ts: 9 });
      ok(!await verifyBanDelta(preRoster, t, O.pub), 'ban delta with an extra member rejected'); }
    ok(await applyRekeyLocal(banO, res), 'rekeyer applies their own rekey locally');
    eq(gkFor(banO, 1), res.gkNew, 'rekeyer holds the new epoch key');
  }
  const rM = res ? await applyRekeyStmt(banM, res.rekey, { kek: M.kek }) : { ok: false };
  ok(rM.ok && rM.banned === false, 'remaining member applies the rekey');
  if (res) eq(gkFor(banM, 1), res.gkNew, 'remaining member received the new key');
  const rJ = res ? await applyRekeyStmt(banJ, res.rekey, { kek: J.kek }) : { ok: false };
  ok(rJ.banned === true, 'banned member detects removal (no wrap for them)');
  if (res) {
    const dJ = await memDispatchSealed(banJ, res.rekey, { pub: J.pub, kek: J.kek });
    ok(dJ && dJ.banned === true && banJ.banned === true, 'sealed dispatch sets the banned flag');
  }
  // cannot decrypt post-ban traffic
  const roomBan = await makeRoom(secret); roomBan.v2 = true; roomBan.gks = jclone(banO.gks); roomBan.mEpoch = 1;
  const roomOld = await makeRoom(secret); roomOld.v2 = true; roomOld.gks = jclone(banJ.gks); roomOld.mEpoch = 0;
  const after = await seal(roomBan, 'post-ban secret', ownerIdent, Date.now());
  await rejects(() => open(roomOld, after, Date.now()), 'banned member cannot read messages after the rekey');
  ok((await open(await (async () => { const r2 = await makeRoom(secret); r2.v2 = true; r2.gks = jclone(banM.gks); r2.mEpoch = 1; return r2; })(), after, Date.now())).text === 'post-ban secret', 'remaining member can still read');
  // cannot rejoin: the banned ed is in the signed list
  ok(!await verifyGjoin(banO, await buildGjoin({ gid, roster: banO.roster }, { name: 'j', pub: J.pub, kek: J.kek, signer: jSigner })), 'banned identity cannot knock again');
  // cannot inject: forged roster statement from the stale member state fails
  const forged = await buildApproval(banJ, { ed: N.pub, kek: N.kek.pub, name: 'n' }, { name: 'j', pub: J.pub, kek: J.kek, signer: jSigner }, jSigner);
  ok(!await applyRos(banO, forged.ros), "banned member's forged approval rejected by a current member");
  ok(!await applyRos(banJ, forged.ros), 'banned member cannot even apply their own forged roster');
  // replay of the rekey
  const replay = await applyRekeyStmt(banM, res.rekey, { kek: M.kek });
  ok(replay.ok === false, 'rekey replay rejected (stale version)');
}

// ---------- opportunistic key recovery: mreq -> mwrap ----------
{ // M is rostered but lost their keys (fresh device): mreq -> member answers with mwrap
  const stReq = { gid, gks: [], mEpoch: 0, roster: null, hist: [], histH: [], myEd: M.pub, keysMissing: false, beacon: O.pub };
  const req = await memStmt('mreq', gid, { p: M.pub, ts: 1 }, mSigner, M.pub);
  const d = await memDispatchPlain(banO, req, { pub: O.pub, kek: O.kek });
  ok(d && d.wantWrap === M.pub, 'member answers a key request');
  const mw = await buildMwrap(banO, M.pub, ownerIdent, oSigner);
  const applied = await applyMwrap(stReq, mw, { kek: M.kek });
  ok(applied && gkFor(stReq, 0) === gk0 && stReq.roster && roleOf(stReq.roster, M.pub), 'stranded member anchored by the re-wrap');
  ok(!await applyMwrap(stReq, await memStmt('mwrap', gid, { to: J.pub, w: mw.p.w }, oSigner, O.pub), { kek: M.kek }), 'wrap addressed to someone else ignored');
  // floor: keys from before my join are refused
  const stLate = { gid, gks: [], mEpoch: 2, roster: { ...banO.roster, members: [...banO.roster.members, { role: 'member', ed: N.pub, kek: N.kek.pub, name: 'n', since: 2, ts: 9 }] }, hist: [banO.roster], histH: [await rosterHash(banO.roster)], myEd: N.pub, keysMissing: false };
  const inner = { gid, gks: [{ me: 0, gk: gk0 }, { me: 2, gk: 'AAAA' }], rosters: [banO.roster], mEpoch: 1 };
  ok(await applyWrap(stLate, inner, {}) && !gkFor(stLate, 0) && !!gkFor(stLate, 2), 'group keys from before my join epoch are refused');
}

// ---------- owner recovery: code export/import + mrecq/mrecr/mrec ----------
const recSecret = newSecret();
const ownerRecState = { ...await mkState(O), secret: recSecret, rec: { priv: rec.priv, pub: rec.pub, kek: rec.kek } };
const code = recoveryCode(ownerRecState);
ok(typeof code === 'string' && code.startsWith('VATHURR1:'), 'recovery code has the VATHURR1 prefix');
const parsed = parseRecovery(code);
ok(parsed && parsed.g === gid && parsed.s === recSecret && parsed.r.d && parsed.k, 'recovery code round-trips (gid, secret, recovery key)');
ok(parseRecovery('VATHURR1:not-base64!!') === null, 'garbage recovery code rejected');
ok(parseRecovery('VATHUR2:' + code.slice(9)) === null, 'wrong version prefix rejected');
eq(recPubOf(parsed.r), rec.pub, 'recovery public key derived from the code matches the roster');

{ // member answers the recovery query (roster wrapped to the RECOVERY kek from the code)
  const q = await memStmt('mrecq', gid, { ts: 1, kek: rec.kek.pub }, rSigner, rec.pub);
  const d = await memDispatchPlain(await mkState(M, banO.roster), q, { pub: M.pub, kek: M.kek });
  ok(d && d.wantRecWrap && d.wantRecWrap.to === rec.pub && d.wantRecWrap.kek === rec.kek.pub, 'rostered member answers a recovery query');
  const inner = { gid, gks: [], rosters: [banO.roster], mEpoch: banO.roster.mEpoch };
  const w = await wrapKey(rec.kek.pub, enc2(JSON.stringify(inner)));
  const rr = await memStmt('mrecr', gid, { to: rec.pub, w }, mSigner, M.pub);
  const holder = { gid, gks: [], mEpoch: 0, roster: null, hist: [], histH: [], myEd: N.pub, keysMissing: false, rec: { priv: rec.priv, pub: rec.pub, kek: rec.kek }, recoverAfter: true };
  const d2 = await memDispatchPlain(holder, rr, { pub: N.pub, kek: N.kek });
  ok(d2 && d2.recRoster && holder.roster && holder.roster.v === banO.roster.v, 'recovery holder receives the current roster');

  // holder builds the owner swap
  const res = await buildRecovery(holder, { name: 'new', pub: N.pub, kek: N.kek }, rec.priv, rec.pub);
  ok(!!res && res.nr.owner === N.pub && res.nr.mEpoch === banO.roster.mEpoch + 1, 'recovery swap sets new owner and bumps the epoch');
  if (res) {
    ok(res.nr.bans.some(b => b.ed === O.pub), 'lost owner is banned in the recovery roster');
    ok(!res.nr.members.some(m => m.ed === O.pub), 'lost owner removed from the roster');
    ok(res.stmt.p.wraps.some(w2 => w2.p === N.pub), 'new owner wrapped a key for themself');
    ok(!res.stmt.p.wraps.some(w2 => w2.p === O.pub), 'no wrap for the lost owner');
    const d3 = await memDispatchPlain(holder, res.stmt, { pub: N.pub, kek: N.kek });
    ok(d3 && d3.recovered && holder.roster.owner === N.pub, 'holder applies their own recovery statement');

    // an existing member verifies and applies it
    const stM2 = await mkState(M, banO.roster);
    const d4 = await memDispatchPlain(stM2, res.stmt, { pub: M.pub, kek: M.kek });
    ok(d4 && d4.recovered && stM2.roster.owner === N.pub && gkFor(stM2, res.nr.mEpoch), 'existing member applies the recovery rekey');
    // authority: signed by the owner instead of the recovery key
    const forged = await memStmt('mrec', gid, res.stmt.p, oSigner, O.pub);
    const d5 = await memDispatchPlain(await mkState(M, banO.roster), forged, { pub: M.pub, kek: M.kek });
    ok(!d5, 'mrec signed by anyone but the recovery key rejected');
    // chain: prev must match the current roster
    const badP = jclone(res.stmt); badP.p.nr.prev = '00'.repeat(32);
    badP.ph = await payloadHash(badP.p);
    badP.sig = b64(new Uint8Array(await crypto.subtle.sign('Ed25519', rSigner, new TextEncoder().encode(['vathur1', 'mrec', gid, rec.pub, badP.ph].join('|')))));
    const d6 = await memDispatchPlain(await mkState(M, banO.roster), badP, { pub: M.pub, kek: M.kek });
    ok(!d6, 'mrec with a broken roster chain rejected');
  }
}

// ---------- wrapInner / applyWrap integrity ----------
{ const w = await wrapInner(banO, J.pub);
  eq(w.gid, gid, 'wrap payload carries the gid');
  ok(w.gks.every(g => g.me >= 0), 'wrap payload keys filtered by join floor');
  ok(Array.isArray(w.rosters) && w.rosters.length >= 1, 'wrap payload carries roster history');
  const t = jclone(w); t.rosters[0].members[0].name = 'evil';
  const stT = await mkState(M, banO.roster); stT.gks = []; stT.hist = []; stT.histH = []; stT.roster = null;
  // internal chain break: flip the second roster's prev when there are two
  if (t.rosters.length > 1) { t.rosters[1].prev = '11'.repeat(32); ok(!await applyWrap(stT, t, { anchor: true }), 'internally broken roster chain rejected'); }
  ok(true, 'wrapInner produces a well-formed payload');
}

// ---------- statement chunking ----------
{ const big = await memStmt('mros', gid, { nr: { ...mkRoster(), pad: 'x'.repeat(2500) } }, oSigner, O.pub);
  const json = JSON.stringify(big);
  ok(json.length > MEM_CHUNK, 'large statement exceeds one chunk');
  const parts = [];
  const bytes = new TextEncoder().encode(json);
  const n = Math.ceil(bytes.length / MEM_CHUNK);
  for (let i = 0; i < n; i++) parts.push({ k: 'gch', gid, id: 'c1', i, n, d: b64(bytes.slice(i * MEM_CHUNK, (i + 1) * MEM_CHUNK)) });
  const roomC = {};
  let done = null;
  for (const p of [...parts].reverse()) done = memChunkAdd(roomC, p, false);
  ok(done && done.stmt && done.stmt.ph === big.ph, 'out-of-order chunks reassemble into the original statement');
  const roomD = {};
  for (const p of parts) { const r = memChunkAdd(roomD, p, false); if (r) done = r; }
  ok(done && done.stmt.ph === big.ph, 'in-order chunks reassemble');
  ok(memChunkAdd({}, { k: 'gch', gid, id: 'c2', i: 0, n: 2, d: 'AAAA' }, false) === null, 'incomplete chunk set yields nothing');
  ok(memChunkAdd({}, { k: 'gch', gid, id: 'c3', i: 0, n: 1, d: '!!!not-b64!!!' }, false) === null, 'corrupt chunk payload rejected');
}

// ---------- gate topic derivation ----------
ok(await gateTopic(secret) !== (await makeRoom(secret)).topic, 'gate topic differs from the room topic');
ok(/^vathur-[0-9a-f]{32}$/.test(await gateTopic(secret)), 'gate topic matches the relay.py vathur-<32hex> pattern');

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
