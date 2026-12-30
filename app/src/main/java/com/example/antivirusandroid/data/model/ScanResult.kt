package com.example.antivirusandroid.data.model

data class ScanResult(
    val id: Long = -1,
    val scanDate: Long = System.currentTimeMillis(),
    val filesScanned: Int = 0,
    val threatsFound: Int = 0,
    val status: String = "COMPLETED"
)
