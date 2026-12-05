package com.coolappstore.everdialer.by.svhp.controller.util

import android.content.Context
import java.io.File

/**
 * Cipherline Hardening: In-app update checker and APK downloader permanently disabled.
 * Zero network calls, zero DownloadManager, zero REQUEST_INSTALL_PACKAGES, zero mutable PendingIntent.
 */
data class ReleaseInfo(
    val tagName: String,
    val apkUrl: String?,
    val releaseNotes: String? = null,
    val publishedAt: String? = null
)

suspend fun fetchLatestRelease(apiUrl: String): ReleaseInfo? = null

suspend fun fetchPlayStoreLatestRelease(playStoreUrl: String = ""): ReleaseInfo? = null

suspend fun fetchReleaseForVersion(apiListUrl: String, version: String): ReleaseInfo? = null

fun isNewerVersion(latest: String, current: String): Boolean = false

fun getApkDestinationFile(): File = File("/dev/null")

fun enqueueApkDownload(context: Context, apkUrl: String): Long? = null

fun installApkAndScheduleDelete(context: Context, file: File) {}

fun downloadAndInstallApk(context: Context, apkUrl: String) {}

fun installApk(context: Context, file: File) {}
