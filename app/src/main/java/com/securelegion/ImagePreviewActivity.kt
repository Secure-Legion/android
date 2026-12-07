package com.securelegion

import android.content.Context
import android.content.Intent
import android.graphics.Bitmap
import android.graphics.Color
import android.graphics.Rect
import android.graphics.RectF
import android.graphics.drawable.GradientDrawable
import android.net.Uri
import android.os.Bundle
import android.util.Log
import android.view.View
import android.widget.Button
import android.widget.EditText
import android.widget.FrameLayout
import android.widget.HorizontalScrollView
import android.widget.ImageView
import android.widget.LinearLayout
import androidx.activity.result.contract.ActivityResultContracts
import androidx.appcompat.app.AppCompatActivity
import androidx.core.view.doOnPreDraw
import androidx.lifecycle.lifecycleScope
import com.securelegion.utils.GlassDialog
import com.securelegion.utils.ChatPhoto
import com.securelegion.utils.ThemedToast
import com.yalantis.ucrop.UCrop
import ja.burhanrashid52.photoeditor.PhotoEditor
import ja.burhanrashid52.photoeditor.PhotoEditorView
import ja.burhanrashid52.photoeditor.SaveSettings
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File

class ImagePreviewActivity : AppCompatActivity() {

    companion object {
        private const val TAG = "ImagePreview"
        private const val EXTRA_IMAGE_URI = "image_uri"
        const val RESULT_IMAGE_URI = "result_image_uri"

        fun createIntent(context: Context, imageUri: Uri): Intent {
            return Intent(context, ImagePreviewActivity::class.java).apply {
                putExtra(EXTRA_IMAGE_URI, imageUri.toString())
            }
        }

        internal fun resultFile(context: Context, data: Intent?): File? {
            val path = data?.getStringExtra(RESULT_IMAGE_URI) ?: return null
            val file = File(path).canonicalFile
            return file.takeIf { it.parentFile == File(context.cacheDir, "images").canonicalFile && it.isFile }
        }
    }

    private lateinit var photoEditorView: PhotoEditorView
    private lateinit var photoEditor: PhotoEditor
    private lateinit var btnUndo: ImageView
    private lateinit var btnRedo: ImageView
    private var currentImageUri: Uri? = null
    private var pendingCropDestUri: Uri? = null
    private var isDrawMode = false
    private var currentBrushColor = Color.RED
    private var hasEditorOverlays = false

    // UCrop result handler
    private val cropLauncher = registerForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) { result ->
        if (result.resultCode == RESULT_OK) {
            val resultUri = UCrop.getOutput(result.data ?: Intent()).let { it ?: pendingCropDestUri }
            pendingCropDestUri = null
            if (resultUri != null) {
                currentImageUri = resultUri
                loadImageIntoEditor(resultUri)
            } else {
                Log.e(TAG, "UCrop returned RESULT_OK but no output URI")
                ThemedToast.show(this, "Crop failed")
            }
        } else if (result.resultCode == UCrop.RESULT_ERROR) {
            pendingCropDestUri = null
            val error = UCrop.getError(result.data ?: return@registerForActivityResult)
            Log.e(TAG, "UCrop error: ${error?.message}", error)
            ThemedToast.show(this, "Crop failed")
        } else {
            pendingCropDestUri = null
        }
    }

    private val brushColors = intArrayOf(
        Color.WHITE,
        Color.RED,
        Color.parseColor("#FF6B00"),
        Color.YELLOW,
        Color.parseColor("#00E676"),
        Color.parseColor("#1E90FF"),
        Color.parseColor("#AA00FF"),
        Color.parseColor("#FF4081"),
        Color.BLACK
    )

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContentView(R.layout.activity_image_preview)

        photoEditorView = findViewById(R.id.photoEditorView)
        btnUndo = findViewById(R.id.btnUndo)
        btnRedo = findViewById(R.id.btnRedo)
        photoEditorView.source.scaleType = ImageView.ScaleType.FIT_CENTER
        photoEditorView.source.adjustViewBounds = true

        photoEditor = PhotoEditor.Builder(this, photoEditorView)
            .setPinchTextScalable(true)
            .build()

        val uriString = intent.getStringExtra(EXTRA_IMAGE_URI)
        if (uriString == null) {
            Log.e(TAG, "No image URI provided")
            finish()
            return
        }
        currentImageUri = Uri.parse(uriString)
        loadImageIntoEditor(currentImageUri!!)

        setupToolbar()
        setupColorPicker()
        updateUndoRedoVisibility()
    }

    private fun loadImageIntoEditor(uri: Uri) {
        setEditorActionsEnabled(false)
        lifecycleScope.launch {
            try {
                val bitmap = withContext(Dispatchers.IO) { ChatPhoto.preview(this@ImagePreviewActivity, uri) }
                photoEditorView.source.setImageBitmap(bitmap)
                photoEditorView.doOnPreDraw { setEditorActionsEnabled(true) }
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                Log.e(TAG, "Failed to load photo preview", e)
                ThemedToast.show(this@ImagePreviewActivity, "Failed to load image")
                finish()
            }
        }
    }

    private fun setEditorActionsEnabled(enabled: Boolean) {
        for (id in intArrayOf(R.id.btnDraw, R.id.btnCrop, R.id.btnText, R.id.btnSend)) {
            findViewById<View>(id).isEnabled = enabled
        }
    }

    private fun setupToolbar() {
        findViewById<ImageView>(R.id.btnClose).setOnClickListener {
            setResult(RESULT_CANCELED)
            finish()
        }

        btnUndo.setOnClickListener {
            val undone = photoEditor.undo()
            Log.d(TAG, "Undo result: $undone")
            updateUndoRedoVisibility()
        }

        btnRedo.setOnClickListener {
            val redone = photoEditor.redo()
            Log.d(TAG, "Redo result: $redone")
            updateUndoRedoVisibility()
        }

        findViewById<FrameLayout>(R.id.btnDraw).setOnClickListener {
            toggleDrawMode()
        }

        findViewById<FrameLayout>(R.id.btnCrop).setOnClickListener {
            launchCrop()
        }

        findViewById<FrameLayout>(R.id.btnText).setOnClickListener {
            showAddTextDialog()
        }

        findViewById<View>(R.id.btnSend).setOnClickListener {
            setEditorActionsEnabled(false)
            saveAndSend()
        }
    }

    private fun updateUndoRedoVisibility() {
        // Always show undo/redo in draw mode; otherwise show only if there are edits
        if (isDrawMode) {
            btnUndo.visibility = View.VISIBLE
            btnRedo.visibility = View.VISIBLE
        } else {
            btnUndo.visibility = View.GONE
            btnRedo.visibility = View.GONE
        }
    }

    private fun toggleDrawMode() {
        isDrawMode = !isDrawMode
        val btnDraw = findViewById<FrameLayout>(R.id.btnDraw)
        val colorStrip = findViewById<HorizontalScrollView>(R.id.colorPickerStrip)

        if (isDrawMode) {
            photoEditor.setBrushDrawingMode(true)
            @Suppress("DEPRECATION") // photoeditor's ShapeBuilder API still unstable
            run {
                photoEditor.brushColor = currentBrushColor
                photoEditor.brushSize = 8f
            }
            hasEditorOverlays = true
            btnDraw.setBackgroundResource(R.drawable.bg_tool_button_active)
            colorStrip.visibility = View.VISIBLE
        } else {
            photoEditor.setBrushDrawingMode(false)
            btnDraw.setBackgroundResource(R.drawable.bg_tool_button)
            colorStrip.visibility = View.GONE
        }
        updateUndoRedoVisibility()
    }

    private fun setupColorPicker() {
        val container = findViewById<LinearLayout>(R.id.colorPickerContainer)
        val dotSize = (32 * resources.displayMetrics.density).toInt()
        val margin = (6 * resources.displayMetrics.density).toInt()

        for (color in brushColors) {
            val dot = View(this).apply {
                layoutParams = LinearLayout.LayoutParams(dotSize, dotSize).apply {
                    marginEnd = margin
                }
                background = GradientDrawable().apply {
                    shape = GradientDrawable.OVAL
                    setColor(color)
                    if (color == Color.BLACK || color == Color.WHITE) {
                        setStroke(
                            (1.5f * resources.displayMetrics.density).toInt(),
                            if (color == Color.BLACK) Color.GRAY else Color.DKGRAY
                        )
                    }
                }
                setOnClickListener {
                    currentBrushColor = color
                    @Suppress("DEPRECATION")
                    run { photoEditor.brushColor = color }
                    updateColorSelection(container, this)
                }
            }
            container.addView(dot)
        }

        // Select red by default (index 1)
        if (container.childCount > 1) {
            updateColorSelection(container, container.getChildAt(1))
        }
    }

    private fun updateColorSelection(container: LinearLayout, selectedView: View) {
        val dotSize = (32 * resources.displayMetrics.density).toInt()
        val selectedSize = (38 * resources.displayMetrics.density).toInt()
        for (i in 0 until container.childCount) {
            val child = container.getChildAt(i)
            val params = child.layoutParams as LinearLayout.LayoutParams
            if (child == selectedView) {
                params.width = selectedSize
                params.height = selectedSize
            } else {
                params.width = dotSize
                params.height = dotSize
            }
            child.layoutParams = params
        }
    }

    private fun launchCrop() {
        // Exit draw mode if active
        if (isDrawMode) toggleDrawMode()

        lifecycleScope.launch {
            try {
                val tempFile = withContext(Dispatchers.IO) {
                    saveBitmapToTemp("crop_input")
                }
                if (tempFile != null && tempFile.exists() && tempFile.length() > 0) {
                    val sourceUri = Uri.fromFile(tempFile)
                    val destFile = File(File(cacheDir, "images").apply { mkdirs() },
                        "cropped_${System.currentTimeMillis()}.jpg")
                    val destUri = Uri.fromFile(destFile)
                    pendingCropDestUri = destUri

                    Log.d(TAG, "Launching UCrop: source=${tempFile.absolutePath} (${tempFile.length()} bytes)")

                    val uCropIntent = UCrop.of(sourceUri, destUri)
                        .withMaxResultSize(1920, 1920)
                        .withOptions(UCrop.Options().apply {
                            setToolbarColor(Color.BLACK)
                            setStatusBarLight(false)
                            setActiveControlsWidgetColor(Color.parseColor("#1E90FF"))
                            setToolbarWidgetColor(Color.WHITE)
                            setRootViewBackgroundColor(Color.BLACK)
                            setCompressionQuality(95)
                            setFreeStyleCropEnabled(true)
                        })
                        .getIntent(this@ImagePreviewActivity)

                    cropLauncher.launch(uCropIntent)
                } else {
                    Log.e(TAG, "saveBitmapToTemp returned null or empty file")
                    ThemedToast.show(this@ImagePreviewActivity, "Failed to prepare image for crop")
                }
            } catch (e: Exception) {
                Log.e(TAG, "Failed to launch crop", e)
                ThemedToast.show(this@ImagePreviewActivity, "Failed to start crop")
            }
        }
    }

    private fun showAddTextDialog() {
        // Exit draw mode if active
        if (isDrawMode) toggleDrawMode()

        val input = EditText(this).apply {
            hint = "Type text..."
            setTextColor(Color.WHITE)
            setHintTextColor(Color.GRAY)
            setBackgroundColor(Color.TRANSPARENT)
            setPadding(48, 24, 48, 24)
        }

        val dialog = GlassDialog.builder(this)
            .setTitle("Add Text")
            .setView(input)
            .setPositiveButton("Add") { _, _ ->
                val text = input.text.toString().trim()
                if (text.isNotEmpty()) {
                    photoEditor.addText(text, currentBrushColor)
                    hasEditorOverlays = true
                    updateUndoRedoVisibility()
                }
            }
            .setNegativeButton("Cancel", null)
            .create()
        GlassDialog.show(dialog)
    }

    private fun saveAndSend() {
        val send = findViewById<Button>(R.id.btnSend)
        send.setText(R.string.preparing_attachment)
        lifecycleScope.launch {
            var staged: File? = null
            try {
                val prepared = withContext(Dispatchers.IO) {
                    val source = requireNotNull(if (hasEditorOverlays) saveBitmapToTemp("edited_image")
                        else copyCurrentImageToTemp())
                    staged = source
                    val bytes = ChatPhoto.prepare(source)
                    try { source.writeBytes(bytes) } finally { bytes.fill(0) }
                    source
                }
                if (isFinishing) return@launch
                setResult(RESULT_OK, Intent().putExtra(RESULT_IMAGE_URI, prepared.absolutePath))
                staged = null
                finish()
            } catch (e: kotlinx.coroutines.CancellationException) {
                throw e
            } catch (e: Exception) {
                send.setText(R.string.send_photo)
                setEditorActionsEnabled(true)
                Log.e(TAG, "Could not prepare the selected image", e)
                ThemedToast.show(this@ImagePreviewActivity, "Could not prepare this image")
            } finally {
                staged?.delete()
            }
        }
    }

    private fun copyCurrentImageToTemp(): File {
        val sourceUri = requireNotNull(currentImageUri)
        val directory = File(cacheDir, "images").apply { mkdirs() }
        return requireNotNull(contentResolver.openInputStream(sourceUri)).use { input ->
            val file = File.createTempFile("image_send_", ".img", directory)
            try {
                file.outputStream().use { input.copyTo(it) }
                file
            } catch (e: Exception) {
                file.delete()
                throw e
            }
        }
    }

    private suspend fun saveBitmapToTemp(prefix: String): File {
        val (snapshot, bounds) = withContext(Dispatchers.Main.immediate) {
            val source = photoEditorView.source
            val displayed = RectF(requireNotNull(source.drawable).bounds)
            source.imageMatrix.mapRect(displayed)
            displayed.offset((source.left + source.paddingLeft).toFloat(), (source.top + source.paddingTop).toFloat())
            val bounds = Rect().also { displayed.roundOut(it) }
            val settings = SaveSettings.Builder().setClearViewsEnabled(false).setTransparencyEnabled(false).build()
            val snapshot = photoEditor.saveAsBitmap(settings)
            snapshot to bounds
        }
        try {
            check(bounds.intersect(0, 0, snapshot.width, snapshot.height)) { "Photo outside the editor" }
            val crop = Bitmap.createBitmap(snapshot, bounds.left, bounds.top, bounds.width(), bounds.height())
            try {
                val directory = File(cacheDir, "images").apply { mkdirs() }
                val output = File.createTempFile(prefix, ".jpg", directory)
                try {
                    output.outputStream().use { check(crop.compress(Bitmap.CompressFormat.JPEG, 90, it)) }
                    return output
                } catch (e: Exception) {
                    output.delete()
                    throw e
                }
            } finally { if (crop !== snapshot) crop.recycle() }
        } finally { snapshot.recycle() }
    }
}
