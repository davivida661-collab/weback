package dev.bots.weback.framework

object GitHubSource {
    const val DEFAULT_REPO = "davivida661-collab/weback-data"
    const val DEFAULT_BRANCH = "main"

    fun rawUrl(
        path: String,
        repo: String = DEFAULT_REPO,
        branch: String = DEFAULT_BRANCH,
    ): String = "https://raw.githubusercontent.com/$repo/$branch/${path.trimStart('/')}"
}
