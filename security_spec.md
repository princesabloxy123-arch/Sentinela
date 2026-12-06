# SentinelaWeb Firestore Security Specification

## 1. Data Invariants
- Every document in `admins/{adminId}` belongs strictly to the authenticated verified admin email (`princesabloxy123@gmail.com`) and matches `request.auth.uid == adminId`.
- Every `visitorSessions/{sessionId}` document has `ownerUid == request.auth.uid`, valid bounded string lengths matching `firebase-blueprint.json`, valid `status` in `['ativo', 'inativo', 'bloqueado']`, and server-enforced `createdAt == request.time` / `updatedAt == request.time`.
- Every subcollection event `visitorSessions/{sessionId}/events/{eventId}` verifies the parent `visitorSessions/{sessionId}` document exists via `get()` (Master Gate), matches `parent.ownerUid == request.auth.uid`, and enforces bounded event fields.
- Every `monitoredTargets/{targetId}` document belongs strictly to `ownerUid == request.auth.uid` and only an authenticated verified admin can read, list, create, update, or delete records.

## 2. Dirty Dozen Adversarial Payloads (Expected: PERMISSION_DENIED)
1. Unauthenticated read/write to `/visitorSessions/sess1`
2. Authenticated non-admin user trying to create `/admins/attackerUid`
3. Unverified email (`email_verified: false`) matching admin email attempting access (Email Spoofing)
4. Shadow Update injecting extra ghost field `isSuperUser: true` on `/visitorSessions/sess1`
5. Identity Spoofing setting `ownerUid: "victim-uid"` on create
6. Mutating immutable `ownerUid` or `createdAt` during update
7. Client-forged `createdAt` or `updatedAt` timestamp != `request.time`
8. Path ID poisoning with 500-char or invalid characters (`../evil`)
9. Oversized string field (`deviceLabel.size() > 120` or `url.size() > 512`)
10. Invalid enum `status: "hacked"` or `eventType: "shell"`
11. Orphaned write to `/visitorSessions/nonexistent/events/ev1` where parent session does not exist
12. Blanket query `list` on `/visitorSessions` without `where('ownerUid', '==', uid)` filter
