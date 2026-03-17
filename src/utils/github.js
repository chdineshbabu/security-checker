import { Octokit } from '@octokit/rest';
import { config } from '../../config/index.js';
import { logger } from './logger.js';

// Helper to get an octokit instance dengan token specified or default config
const getOctokit = (token) => new Octokit({ auth: token || config.github.token });

/**
 * Fetch the full repo tree (all files) for a branch.
 * Returns array of blob entries: { path, sha, size, type }
 */
export async function getRepoTree(owner, repo, branch, token) {
    const { data: ref } = await getOctokit(token).git.getRef({
        owner, repo, ref: `heads/${branch}`,
    });
    const sha = ref.object.sha;
    const { data: tree } = await getOctokit(token).git.getTree({
        owner, repo, tree_sha: sha, recursive: 'true',
    });
    return tree.tree.filter(f => f.type === 'blob');
}

/**
 * Get the latest commit SHA for a branch.
 */
export async function getLatestCommitSha(owner, repo, branch, token) {
    const { data: ref } = await getOctokit(token).git.getRef({
        owner, repo, ref: `heads/${branch}`,
    });
    return ref.object.sha;
}

/**
 * Fetch the UTF-8 content of a single file at a given ref.
 */
export async function getFileContent(owner, repo, path, ref, token) {
    const { data } = await getOctokit(token).repos.getContent({ owner, repo, path, ref });
    return Buffer.from(data.content, 'base64').toString('utf-8');
}

/**
 * Fetch the changed files for a specific commit.
 * Returns array of { filename, patch, status, additions, deletions }
 */
export async function getCommitDiff(owner, repo, commitSha, token) {
    const { data } = await getOctokit(token).repos.getCommit({ owner, repo, ref: commitSha });
    return data.files || [];
}

/**
 * Post a comment on a PR (uses issues.createComment since PRs are issues).
 */
export async function postPrComment(owner, repo, prNumber, body, token) {
    return getOctokit(token).issues.createComment({ owner, repo, issue_number: prNumber, body });
}

/**
 * Create a new GitHub issue with labels.
 */
export async function createIssue(owner, repo, title, body, labels, token) {
    return getOctokit(token).issues.create({ owner, repo, title, body, labels });
}

/**
 * Find the PR associated with a commit SHA (returns first match or null).
 */
export async function getPrForCommit(owner, repo, commitSha, token) {
    try {
        const { data } = await getOctokit(token).repos.listPullRequestsAssociatedWithCommit({
            owner, repo, commit_sha: commitSha,
        });
        return data[0] || null;
    } catch (err) {
        logger.warn({ err: err.message }, 'Could not look up PR for commit');
        return null;
    }
}

/**
 * List all repositories accessible by the token.
 */
export async function listRepos(token) {
    const { data } = await getOctokit(token).repos.listForAuthenticatedUser({
        visibility: 'all',
        sort: 'updated',
        per_page: 100,
    });
    return data.map(r => ({ full_name: r.full_name, owner: r.owner.login, name: r.name, id: r.id }));
}

/**
 * List branches for a repo.
 */
export async function listBranches(token, owner, repo) {
    const { data } = await getOctokit(token).repos.listBranches({
        owner, repo, per_page: 100
    });
    return data.map(b => b.name);
}
