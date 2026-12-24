package org.ronininc.scripturearmor.companion

import android.content.Intent
import android.os.Bundle
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import androidx.camera.core.CameraSelector
import androidx.camera.core.ImageCapture
import androidx.camera.core.ImageCaptureException
import androidx.camera.core.ImageProxy
import androidx.camera.core.Preview
import androidx.camera.lifecycle.ProcessCameraProvider
import androidx.core.content.ContextCompat
import org.ronininc.scripturearmor.companion.databinding.ActivityCaptureBinding

class CaptureActivity : AppCompatActivity() {
    private lateinit var binding: ActivityCaptureBinding
    private var imageCapture: ImageCapture? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        CompanionInsets.enableEdgeToEdge(this)
        binding = ActivityCaptureBinding.inflate(layoutInflater)
        setContentView(binding.root)
        CompanionInsets.applyOverlayInsets(binding.shutter, extraBottom = dp(8))
        startCamera()
        binding.shutter.setOnClickListener { takePhoto() }
    }

    private fun startCamera() {
        val future = ProcessCameraProvider.getInstance(this)
        future.addListener({
            val provider = future.get()
            val preview = Preview.Builder().build().also { it.setSurfaceProvider(binding.previewView.surfaceProvider) }
            imageCapture = ImageCapture.Builder().setCaptureMode(ImageCapture.CAPTURE_MODE_MINIMIZE_LATENCY).build()
            provider.unbindAll()
            provider.bindToLifecycle(this, CameraSelector.DEFAULT_BACK_CAMERA, preview, imageCapture)
        }, ContextCompat.getMainExecutor(this))
    }

    private fun takePhoto() {
        val capture = imageCapture ?: return
        // Taken in memory, so the photo is never on the phone unsealed.
        capture.takePicture(ContextCompat.getMainExecutor(this), object : ImageCapture.OnImageCapturedCallback() {
            override fun onCaptureSuccess(image: ImageProxy) {
                try {
                    val jpeg = image.use { PhotoTurn.marked(it.planes[0].buffer.run { ByteArray(remaining()).also { out -> get(out) } }, it.imageInfo.rotationDegrees) }
                    val name = "field-${System.currentTimeMillis()}.jpg"
                    PhoneVault(this@CaptureActivity).write(name, jpeg)
                    setResult(RESULT_OK, Intent().putExtra(EXTRA_PHOTO, name))
                    finish()
                } catch (e: Exception) {
                    Toast.makeText(this@CaptureActivity, "The photo could not be sealed, so it was not kept.", Toast.LENGTH_LONG).show()
                }
            }

            override fun onError(exception: ImageCaptureException) {
                Toast.makeText(this@CaptureActivity, exception.message ?: "capture failed", Toast.LENGTH_LONG).show()
            }
        })
    }

    private fun dp(value: Int): Int = (value * resources.displayMetrics.density).toInt()

    companion object {
        const val EXTRA_PHOTO = "photoName"
    }
}
