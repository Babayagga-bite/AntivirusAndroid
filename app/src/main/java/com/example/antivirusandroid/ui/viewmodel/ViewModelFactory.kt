package com.example.antivirusandroid.ui.viewmodel

import android.app.Application
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import com.example.antivirusandroid.AntivirusApplication

class AntivirusViewModelFactory(private val activity: FragmentActivity) : ViewModelProvider.Factory {
    @Suppress("UNCHECKED_CAST")
    override fun <T : ViewModel> create(modelClass: Class<T>): T {
        val application = activity.application as AntivirusApplication
        return AntivirusViewModel(application) as T
    }
}
