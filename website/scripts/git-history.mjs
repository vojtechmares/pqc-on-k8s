// The guide dates come from the git history (src/lib/git-dates.mjs), which leaves them out in a
// shallow clone, where the history would give wrong dates. Builds on Workers Builds had no dates,
// so on Workers Builds this fetches the full history before `astro build`, and says in the build
// log what it found. It never fails the build: without the history, the guides go without dates.
import { execFileSync } from 'node:child_process';

/** Runs git without ever waiting for a password prompt. */
function git(args, timeout = 10_000) {
  return execFileSync('git', args, {
    encoding: 'utf8',
    stdio: ['ignore', 'pipe', 'pipe'],
    timeout,
    env: { ...process.env, GIT_TERMINAL_PROMPT: '0' },
  }).trim();
}

/** The first line of a git error, without any credentials in a URL. */
function reason(err) {
  const text = String(err.stderr || err.message).trim().split('\n')[0];
  return text.replace(/\/\/[^/@\s]+@/g, '//***@');
}

if (process.env.WORKERS_CI === '1') {
  let shallow;
  try {
    shallow = git(['rev-parse', '--is-shallow-repository']) === 'true';
  } catch (err) {
    console.warn(`git: not a repository, the guides get no dates (${reason(err)})`);
  }
  if (shallow === false) console.log('git: full history');
  if (shallow) {
    try {
      git(['fetch', '--unshallow', '--quiet'], 120_000);
      console.log('git: fetched the full history of the shallow clone');
    } catch (err) {
      console.warn(`git: could not fetch the full history, the guides get no dates (${reason(err)})`);
    }
  }
}
