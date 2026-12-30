package com.example.antivirusandroid

import android.Manifest
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Environment
import android.provider.Settings
import androidx.activity.result.ActivityResultLauncher
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment
import androidx.fragment.app.FragmentManager
import androidx.fragment.app.FragmentTransaction
import androidx.lifecycle.ViewModelProvider
import com.example.antivirusandroid.data.repository.AntivirusRepository
import com.example.antivirusandroid.ui.fragment.DashboardFragment
import com.example.antivirusandroid.ui.fragment.ScanFragment
import com.example.antivirusandroid.ui.fragment.SettingsFragment
import com.example.antivirusandroid.ui.fragment.ThreatsFragment
import com.example.antivirusandroid.ui.viewmodel.AntivirusViewModel

class MainActivity : AppCompatActivity() {

    private lateinit var repository: AntivirusRepository
    private lateinit var viewModel: AntivirusViewModel
    private lateinit var manageStorageLauncher: ActivityResultLauncher<Intent>
    private lateinit var permissionLauncher: ActivityResultLauncher<Array<String>>

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_main)

        val app = application as AntivirusApplication
        repository = app.repository
        viewModel = ViewModelProvider(this)[AntivirusViewModel::class.java]

        manageStorageLauncher = registerForActivityResult(
            ActivityResultContracts.StartActivityForResult()
        ) { _ ->
            // Resultado ignorado; el estado se consulta cuando se necesita
        }

        permissionLauncher = registerForActivityResult(
            ActivityResultContracts.RequestMultiplePermissions()
        ) { isGranted ->
            val allGranted = isGranted.values.all { it }
            if (allGranted) {
                // Permisos concedidos
            }
        }

        val bottomNav =
            findViewById<com.google.android.material.bottomnavigation.BottomNavigationView>(R.id.bottom_nav)
        bottomNav.setOnItemSelectedListener { item ->
            when (item.itemId) {
                R.id.nav_dashboard -> showFragment(DashboardFragment.newInstance())
                R.id.nav_scan -> showFragment(ScanFragment.newInstance())
                R.id.nav_threats -> {
                    viewModel.selectScan(null)
                    showFragment(ThreatsFragment.newInstance())
                }
                R.id.nav_settings -> showFragment(SettingsFragment.newInstance())
                else -> false
            }
        }

        if (savedInstanceState == null) {
            showFragment(DashboardFragment.newInstance())
            bottomNav.selectedItemId = R.id.nav_dashboard
        }

        requestStoragePermissions()
    }

    private fun requestStoragePermissions() {
        val perms = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            arrayOf(
                Manifest.permission.READ_MEDIA_IMAGES,
                Manifest.permission.READ_MEDIA_VIDEO,
                Manifest.permission.READ_MEDIA_AUDIO,
                Manifest.permission.POST_NOTIFICATIONS
            )
        } else {
            arrayOf(Manifest.permission.READ_EXTERNAL_STORAGE)
        }
        val missing = perms.filter {
            ContextCompat.checkSelfPermission(this, it) != android.content.pm.PackageManager.PERMISSION_GRANTED
        }
        if (missing.isNotEmpty()) {
            permissionLauncher.launch(missing.toTypedArray())
        }
    }

    fun showManageStorageSettings() {
        // El acceso completo por app solo existe desde Android 11 (API 30)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return
        val intent = Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION).apply {
            data = Uri.parse("package:$packageName")
        }
        try {
            manageStorageLauncher.launch(intent)
        } catch (e: Exception) {
            // Sin pantalla de ajustes disponible
        }
    }

    fun isStorageManagerEnabled(): Boolean {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            Environment.isExternalStorageManager()
        } else {
            true
        }
    }

    private fun showFragment(fragment: Fragment): Boolean {
        val fm: FragmentManager = supportFragmentManager
        val ft: FragmentTransaction = fm.beginTransaction()
        ft.replace(R.id.container, fragment)
        ft.addToBackStack(null)
        ft.commit()
        return true
    }

    fun getViewModel(): AntivirusViewModel = viewModel
    fun getRepository(): AntivirusRepository = repository

    /** Muestra las amenazas de un escaneo concreto (desde "Escaneos recientes"). */
    fun openThreatsForScan(scanId: Long) {
        val bottomNav =
            findViewById<com.google.android.material.bottomnavigation.BottomNavigationView>(R.id.bottom_nav)
        if (bottomNav.selectedItemId != R.id.nav_threats) {
            bottomNav.selectedItemId = R.id.nav_threats
        }
        viewModel.selectScan(scanId)
    }
}
