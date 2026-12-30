# Add project specific ProGuard rules here.
# By default, the flags in this file are appended to flags specified
# in /home/alexander/AndroidStudioProjects/AntivirusAndroid/app/build.gradle.kts
# You can edit this file to customize which classes are kept.

# Keep Room entities, DAOs and database
-keep class com.example.antivirusandroid.data.local.** { *; }

# Keep ViewModel and repository
-keep class com.example.antivirusandroid.ui.viewmodel.** { *; }
-keep class com.example.antivirusandroid.data.repository.** { *; }
