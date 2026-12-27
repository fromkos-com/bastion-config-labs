// Pinned public-artifact download. AWS calls go through src/lab/aws.js.
import { requireThat, sha } from './state.js';
export async function downloadPinned(url, digest, fetcher = fetch) {
  const u = new URL(url);
  requireThat(u.protocol === 'https:' && !u.username && !u.password && u.hostname === 'bastion-dist-072842666734.s3.us-east-1.amazonaws.com',
    'ARTIFACT_URL_DENIED', 'Use the released Bastion distribution bucket over credential-free HTTPS, without redirects.');
  const response = await fetcher(u.href, { redirect:'error', signal:AbortSignal.timeout(30000) });
  requireThat(response.ok && response.body, 'ARTIFACT_FETCH_FAILED', 'Pinned artifact could not be downloaded.');
  let length=0;const chunks=[];
  for await (const chunk of response.body) { length+=chunk.length;requireThat(length<=32*1024*1024,'ARTIFACT_TOO_LARGE','Artifact exceeds 32 MiB.');chunks.push(Buffer.from(chunk)); }
  const bytes=Buffer.concat(chunks);
  requireThat(sha(bytes) === digest, 'ARTIFACT_DIGEST_MISMATCH', 'Artifact content does not match the approved digest.'); return bytes;
}
