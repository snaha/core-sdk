// Reproductions for the feedback on ethersphere/core-sdk pull request 68, at 7fa8251.
// The numbers in the test titles match the numbered points of the comment.
// A passing test means the behaviour described in its title was reproduced.
import { expect, it } from 'vitest'
import { AccessTable } from '../src/act/access-table.js'
import { ActHistory, LATEST_TIMESTAMP } from '../src/act/history.js'
import { Act, ActError, ActReference } from '../src/act/index.js'
import { accessKeyWrapKey, contentReferenceKey, lookupKey, sharedSecret, transcrypt } from '../src/act/keys.js'
import { PrivateKey } from '../src/bytes/private-key.js'
import { Reference } from '../src/bytes/reference.js'
import { ChunkSplitter } from '../src/chunk/chunk-splitter.js'
import { ChunkJoiner } from '../src/chunk/joiner.js'

const randomBytes = (length: number) => crypto.getRandomValues(new Uint8Array(length))
const newKey = () => new PrivateKey(randomBytes(32))
const HISTORY_TEST_TIMEOUT_MS = 60_000
const xor = (a: Uint8Array, b: Uint8Array) => a.map((value, i) => value ^ b[i]!)

// An in-memory chunk store that counts fetches.
function newStore() {
  const chunks = new Map<string, Uint8Array>()
  const store = {
    fetches: 0,
    fetch: async (address: Reference) => {
      store.fetches++
      const data = chunks.get(new Reference(address).toHex())
      if (!data) throw new Error('missing chunk')

      return data
    },
    onChunk: async (chunk: { address: Reference; data: Uint8Array }) => {
      chunks.set(chunk.address.toHex(), chunk.data)
    },
  }

  return store
}
type Store = ReturnType<typeof newStore>

// Uploads some content and returns its (encrypted) reference.
const upload = (store: Store, text: string) =>
  ChunkSplitter.split(new TextEncoder().encode(text), { encrypted: true, onChunk: store.onChunk })

// The latest history entry with its parsed access table. Everything here is public chunks.
async function latest(store: Store, history: Reference) {
  const entry = (await (await ActHistory.load(history, store.fetch)).lookup(LATEST_TIMESTAMP))!
  const table = AccessTable.parse(await ChunkJoiner.collect(entry.reference, store.fetch))

  return { entry, table, nonce: BigInt(entry.metadata.actnonce!) }
}

it('1. a revoked grantee re-adds the old ACT to the history and others accept their references', async () => {
  const store = newStore()
  const publisher = newKey()
  const alice = newKey()
  const bob = newKey()
  const io = { fetch: store.fetch, onChunk: store.onChunk }

  const v1 = await Act.updateGrantees({ privateKey: publisher, add: [alice.publicKey(), bob.publicKey()], ...io })
  const v2 = await Act.updateGrantees({ privateKey: publisher, history: v1.history, revoke: [bob.publicKey()], ...io })

  // Bob reads the access key of v1 with his own key, as any grantee of v1 can.
  const old = await latest(store, v1.history)
  const secret = sharedSecret(bob, publisher.publicKey())
  const oldAccessKey = transcrypt(accessKeyWrapKey(secret, old.nonce), old.table.get(lookupKey(secret))!)

  // Bob encrypts a reference to his own content under that key.
  const bobsContent = await upload(store, 'written by revoked bob')
  const nonce = randomBytes(16)
  const bobsReference = ActReference.seal(
    transcrypt(contentReferenceKey(oldAccessKey, nonce), bobsContent.toUint8Array()),
    nonce,
  )

  // Bob adds the v1 entry to the real history again, as the newest one. No signature is needed.
  const history = await ActHistory.load(v2.history, store.fetch)
  await history.add(BigInt(Math.floor(Date.now() / 1000)) + 1000n, old.entry.reference, old.entry.metadata)
  const forgedHistory = await history.save(store.onChunk)

  // Alice, still a grantee, decrypts bob's reference from that history without an error.
  const decrypted = await Act.decryptReference({
    privateKey: alice,
    publisher: publisher.publicKey(),
    reference: bobsReference,
    history: forgedHistory,
    fetch: store.fetch,
  })
  expect(decrypted.toHex()).toBe(bobsContent.toHex())

  // The publisher lists the grantees of that history and bob is back.
  const grantees = await Act.getGrantees({ privateKey: publisher, history: forgedHistory, fetch: store.fetch })
  expect(grantees.map(grantee => grantee.toHex())).toContain(bob.publicKey().toHex())

  // If the publisher then shares on that history, bob can read it again.
  const newContent = await upload(store, 'shared after bob was revoked')
  const shared = await Act.encryptReference({
    privateKey: publisher,
    reference: newContent,
    history: forgedHistory,
    fetch: store.fetch,
  })
  const bobReads = await Act.decryptReference({
    privateKey: bob,
    publisher: publisher.publicKey(),
    reference: shared.reference,
    history: forgedHistory,
    fetch: store.fetch,
  })
  expect(bobReads.toHex()).toBe(newContent.toHex())
})

it('2. an encrypted reference can be pointed at other content without any key', async () => {
  const store = newStore()
  const publisher = newKey()
  const alice = newKey()
  const { history } = await Act.updateGrantees({
    privateKey: publisher,
    add: [alice.publicKey()],
    fetch: store.fetch,
    onChunk: store.onChunk,
  })

  const realContent = await upload(store, 'real')
  const otherContent = await upload(store, 'other')
  const { reference } = await Act.encryptReference({
    privateKey: publisher,
    reference: realContent,
    history,
    fetch: store.fetch,
  })

  // Knowing only realContent and the encrypted reference: body xor real xor other.
  const forged = ActReference.seal(
    xor(xor(reference.body, realContent.toUint8Array()), otherContent.toUint8Array()),
    reference.nonce!,
  )

  const decrypted = await Act.decryptReference({
    privateKey: alice,
    publisher: publisher.publicKey(),
    reference: forged,
    history,
    fetch: store.fetch,
  })
  expect(decrypted.toHex()).toBe(otherContent.toHex())
})

it('3. decrypting with the wrong version gives a wrong reference and no error', async () => {
  const store = newStore()
  const publisher = newKey()
  const alice = newKey()
  const bob = newKey()
  const io = { fetch: store.fetch, onChunk: store.onChunk }

  const v1 = await Act.updateGrantees({ privateKey: publisher, add: [alice.publicKey(), bob.publicKey()], ...io })
  const content = await upload(store, 'content')
  const { reference } = await Act.encryptReference({
    privateKey: publisher,
    reference: content,
    history: v1.history,
    fetch: store.fetch,
  })
  const v2 = await Act.updateGrantees({ privateKey: publisher, history: v1.history, revoke: [bob.publicKey()], ...io })

  // No timestamp, so the latest version (v2) is used for a reference made under v1.
  const decrypted = await Act.decryptReference({
    privateKey: alice,
    publisher: publisher.publicKey(),
    reference,
    history: v2.history,
    fetch: store.fetch,
  })
  expect(decrypted.toHex()).not.toBe(content.toHex())
})

it('4. two ACTs of one publisher have the same lookup keys', async () => {
  const store = newStore()
  const publisher = newKey()
  const alice = newKey()
  const io = { fetch: store.fetch, onChunk: store.onChunk }
  const lookupKeys = async (history: Reference) => {
    const { table } = await latest(store, history)

    return Object.keys(JSON.parse(new TextDecoder().decode(table.serialize())).entries)
  }

  const first = await lookupKeys(
    (await Act.updateGrantees({ privateKey: publisher, add: [alice.publicKey()], ...io })).history,
  )
  const second = await lookupKeys(
    (await Act.updateGrantees({ privateKey: publisher, add: [alice.publicKey()], ...io })).history,
  )

  // Separate ACTs with separate access keys, yet the publisher's and alice's rows have the same keys.
  expect(first).toHaveLength(2)
  expect([...second].sort()).toEqual([...first].sort())
})

it('5. a malformed hex private key ends up in the error message', async () => {
  const store = newStore()
  const keyMaterial = 'ab'.repeat(31)
  const malformed = 'zz' + keyMaterial

  const error = await Act.updateGrantees({ privateKey: malformed, fetch: store.fetch, onChunk: store.onChunk }).catch(
    (e: Error) => e,
  )
  expect((error as Error).message).toContain(keyMaterial)
})

it('add and revoke of one key in a new ACT leaves it readable and off the grantee list (found by agazso)', async () => {
  const store = newStore()
  const publisher = newKey()
  const bob = newKey()
  const carol = newKey()
  const io = { fetch: store.fetch, onChunk: store.onChunk }

  const updated = await Act.updateGrantees({
    privateKey: publisher,
    add: [bob.publicKey(), carol.publicKey()],
    revoke: [bob.publicKey()],
    ...io,
  })
  const content = await upload(store, 'content')
  const { reference } = await Act.encryptReference({
    privateKey: publisher,
    reference: content,
    history: updated.history,
    fetch: store.fetch,
  })

  // The grantee list has only carol.
  const listed = await Act.getGrantees({ privateKey: publisher, granteeList: updated.granteeList, fetch: store.fetch })
  expect(listed.map(grantee => grantee.toHex())).toEqual([carol.publicKey().toHex()])

  // Bob, who was revoked in the same call, can still read.
  const decrypted = await Act.decryptReference({
    privateKey: bob,
    publisher: publisher.publicKey(),
    reference,
    history: updated.history,
    fetch: store.fetch,
  })
  expect(decrypted.toHex()).toBe(content.toHex())

  // The history refuses every later listing and update.
  const errorCode = (call: Promise<unknown>) =>
    call.then(
      () => undefined,
      e => (e instanceof ActError ? e.code : e),
    )
  expect(
    await errorCode(Act.getGrantees({ privateKey: publisher, history: updated.history, fetch: store.fetch })),
  ).toBe('INCONSISTENT_HISTORY')
  expect(
    await errorCode(
      Act.updateGrantees({ privateKey: publisher, history: updated.history, add: [newKey().publicKey()], ...io }),
    ),
  ).toBe('INCONSISTENT_HISTORY')
})

it(
  '7. reading an old version walks the whole history, and pruning gives the same result',
  async () => {
    const VERSIONS = 200
    const DAY_MS = 86_400_000
    const store = newStore()
    const publisher = newKey()
    const io = { fetch: store.fetch, onChunk: store.onChunk }

    // 200 versions, 1 to 30 days apart.
    const realNow = Date.now
    let now = 1_600_000_000_000
    Date.now = () => now
    const timestamps: bigint[] = []
    let history: Reference | undefined
    for (let i = 0; i < VERSIONS; i++) {
      now += DAY_MS * (1 + ((i * 7) % 30))
      timestamps.push(BigInt(now / 1000))
      history = (await Act.updateGrantees({ privateKey: publisher, history, add: [newKey().publicKey()], ...io }))
        .history
    }
    Date.now = realNow

    // The same lookup, skipping forks whose path sorts before the wanted key.
    // History keys are LATEST_TIMESTAMP - timestamp as decimal digits, all of one length.
    const prunedLookup = async (root: any, loader: any, timestamp: bigint): Promise<bigint | undefined> => {
      const wanted = new TextEncoder().encode((LATEST_TIMESTAMP - timestamp).toString())
      const walk = async (node: any, path: Uint8Array): Promise<bigint | undefined> => {
        for (let i = 0; i < path.length && i < wanted.length; i++) {
          if (path[i]! > wanted[i]!) break
          if (path[i]! < wanted[i]!) return undefined
        }
        await loader.ensureLoaded(node)
        if (node.targetAddress.some((byte: number) => byte !== 0)) {
          const reversed = BigInt(new TextDecoder().decode(path))
          if (reversed !== 0n && LATEST_TIMESTAMP - timestamp <= reversed) return LATEST_TIMESTAMP - reversed
        }
        for (const key of [...node.forks.keys()].sort((a: number, b: number) => a - b)) {
          const fork = node.forks.get(key)
          const found = await walk(fork.node, Uint8Array.from([...path, ...fork.prefix]))
          if (found !== undefined) return found
        }

        return undefined
      }

      return walk(root, new Uint8Array(0))
    }

    let sameResult = 0
    let lookups = 0
    let oldest: { current: number; pruned: number } | undefined
    for (const exact of timestamps) {
      for (const timestamp of [exact, exact + 5n]) {
        store.fetches = 0
        const current = await (await ActHistory.load(history!, store.fetch)).lookup(timestamp)
        const currentFetches = store.fetches

        store.fetches = 0
        const loaded: any = await ActHistory.load(history!, store.fetch)
        const pruned = await prunedLookup(loaded.root, loaded, timestamp)
        const prunedFetches = store.fetches

        lookups++
        if (current!.timestamp === pruned) sameResult++
        oldest ??= { current: currentFetches, pruned: prunedFetches }
      }
    }

    console.log(`7. oldest of ${VERSIONS} versions: ${oldest!.current} fetches now, ${oldest!.pruned} with pruning`)
    expect(sameResult).toBe(lookups)
    expect(oldest!.current).toBeGreaterThan(VERSIONS)
    expect(oldest!.pruned).toBeLessThan(20)
  },
  HISTORY_TEST_TIMEOUT_MS,
)

it('9. JSON.stringify fails on the encryptReference result', async () => {
  const store = newStore()
  const publisher = newKey()
  const { history } = await Act.updateGrantees({
    privateKey: publisher,
    add: [newKey().publicKey()],
    fetch: store.fetch,
    onChunk: store.onChunk,
  })
  const result = await Act.encryptReference({
    privateKey: publisher,
    reference: await upload(store, 'content'),
    history,
    fetch: store.fetch,
  })

  expect(() => JSON.stringify(result)).toThrow(TypeError)
})
