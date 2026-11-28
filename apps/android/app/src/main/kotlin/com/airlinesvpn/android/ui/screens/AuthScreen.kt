package com.airlinesvpn.android.ui.screens

import androidx.compose.foundation.Image
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.ContentPaste
import androidx.compose.material.icons.rounded.QrCodeScanner
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.airlinesvpn.android.R
import com.airlinesvpn.android.ui.theme.LocalAirlinesColors

@Composable
fun AuthScreen(
    clipboardUrl: String?,
    isLoading: Boolean,
    errorMessage: String,
    onLogin: (String) -> Unit,
    onScanQr: () -> Unit,
    onPasteFromClipboard: () -> String,
    onOpenUrl: (String) -> Unit
) {
    val c = LocalAirlinesColors.current
    var urlInput by remember { mutableStateOf("") }

    Column(
        modifier = Modifier
            .fillMaxSize()
            .background(c.bg)
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 22.dp, vertical = 28.dp),
        horizontalAlignment = Alignment.CenterHorizontally
    ) {
        Spacer(modifier = Modifier.height(14.dp))

        Box(
            modifier = Modifier
                .size(84.dp)
                .clip(CircleShape)
                .background(c.surface)
                .border(1.5.dp, c.lineStrong, CircleShape),
            contentAlignment = Alignment.Center
        ) {
            Image(
                painter = painterResource(id = R.drawable.brand_crest),
                contentDescription = "AirlinesVPN",
                modifier = Modifier.size(54.dp)
            )
        }

        Spacer(modifier = Modifier.height(14.dp))

        Text(
            text = "AirlinesVPN",
            color = c.navy,
            fontSize = 24.sp,
            fontWeight = FontWeight.ExtraBold
        )
        Spacer(modifier = Modifier.height(4.dp))
        Text(
            text = "Подключение в один клик по официальной ссылке подписки",
            color = c.muted,
            fontSize = 13.sp,
            textAlign = TextAlign.Center
        )

        Spacer(modifier = Modifier.height(22.dp))

        // 1-click clipboard auto-detect card
        if (!clipboardUrl.isNullOrBlank()) {
            Column(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(16.dp))
                    .background(c.blueSoft)
                    .border(1.dp, c.blue.copy(alpha = 0.28f), RoundedCornerShape(16.dp))
                    .clickable(enabled = !isLoading) { onLogin(clipboardUrl) }
                    .padding(14.dp)
            ) {
                Text(
                    text = "Найдена подписка AirlinesVPN в буфере",
                    color = c.blue,
                    fontSize = 12.5.sp,
                    fontWeight = FontWeight.ExtraBold
                )
                Spacer(modifier = Modifier.height(4.dp))
                Text(
                    text = "Нажмите, чтобы войти и сразу подключить маршруты",
                    color = c.ink2,
                    fontSize = 11.5.sp
                )
            }
            Spacer(modifier = Modifier.height(14.dp))
        }

        // Main login card
        Column(
            modifier = Modifier
                .fillMaxWidth()
                .clip(RoundedCornerShape(20.dp))
                .background(c.surface)
                .border(1.dp, c.line, RoundedCornerShape(20.dp))
                .padding(18.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Text(
                text = "Ссылка подписки",
                color = c.navy,
                fontSize = 13.5.sp,
                fontWeight = FontWeight.Bold
            )

            OutlinedTextField(
                value = urlInput,
                onValueChange = { urlInput = it },
                placeholder = { Text("https://sub.airlinesvpn.com/...", fontSize = 13.sp, color = c.muted) },
                singleLine = true,
                shape = RoundedCornerShape(13.dp),
                colors = OutlinedTextFieldDefaults.colors(
                    focusedBorderColor = c.blue,
                    unfocusedBorderColor = c.lineStrong,
                    focusedContainerColor = c.surface2,
                    unfocusedContainerColor = c.surface2,
                    focusedTextColor = c.ink,
                    unfocusedTextColor = c.ink
                ),
                modifier = Modifier.fillMaxWidth()
            )

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp)
            ) {
                OutlinedButton(
                    onClick = {
                        val pasted = onPasteFromClipboard()
                        if (pasted.isNotBlank()) urlInput = pasted
                    },
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.weight(1f).height(42.dp)
                ) {
                    Icon(Icons.Rounded.ContentPaste, contentDescription = null, modifier = Modifier.size(16.dp), tint = c.navy)
                    Spacer(modifier = Modifier.size(6.dp))
                    Text("Вставить", color = c.navy, fontSize = 12.5.sp, fontWeight = FontWeight.Bold)
                }

                OutlinedButton(
                    onClick = onScanQr,
                    shape = RoundedCornerShape(12.dp),
                    modifier = Modifier.weight(1f).height(42.dp)
                ) {
                    Icon(Icons.Rounded.QrCodeScanner, contentDescription = null, modifier = Modifier.size(16.dp), tint = c.navy)
                    Spacer(modifier = Modifier.size(6.dp))
                    Text("QR-код", color = c.navy, fontSize = 12.5.sp, fontWeight = FontWeight.Bold)
                }
            }

            if (errorMessage.isNotBlank()) {
                Text(
                    text = errorMessage,
                    color = c.danger,
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    modifier = Modifier
                        .fillMaxWidth()
                        .clip(RoundedCornerShape(10.dp))
                        .background(c.dangerBg)
                        .padding(10.dp)
                )
            }

            Button(
                onClick = { onLogin(urlInput) },
                enabled = !isLoading && urlInput.isNotBlank(),
                shape = RoundedCornerShape(999.dp),
                colors = ButtonDefaults.buttonColors(containerColor = c.blue, contentColor = Color.White),
                elevation = ButtonDefaults.buttonElevation(0.dp, 0.dp),
                modifier = Modifier.fillMaxWidth().height(46.dp)
            ) {
                if (isLoading) {
                    CircularProgressIndicator(color = Color.White, strokeWidth = 2.dp, modifier = Modifier.size(20.dp))
                } else {
                    Text("Войти по подписке", fontSize = 14.5.sp, fontWeight = FontWeight.Bold)
                }
            }
        }

        Spacer(modifier = Modifier.height(18.dp))

        Text(
            text = "Где взять ссылку подписки?",
            color = c.muted,
            fontSize = 12.sp,
            fontWeight = FontWeight.SemiBold
        )
        Spacer(modifier = Modifier.height(8.dp))

        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            RescuePill("Бот Telegram", Modifier.weight(1f)) { onOpenUrl("https://t.me/AirlinesVPNbot") }
            RescuePill("Кабинет", Modifier.weight(1f)) { onOpenUrl("https://airlinesvpn.com/cabinet") }
            RescuePill("Поддержка", Modifier.weight(1f)) { onOpenUrl("https://t.me/AirlinesVPNsupport") }
        }
    }
}

@Composable
private fun RescuePill(label: String, modifier: Modifier, onClick: () -> Unit) {
    val c = LocalAirlinesColors.current
    Box(
        modifier = modifier
            .clip(RoundedCornerShape(11.dp))
            .background(c.surface)
            .border(1.dp, c.line, RoundedCornerShape(11.dp))
            .clickable(onClick = onClick)
            .padding(vertical = 10.dp),
        contentAlignment = Alignment.Center
    ) {
        Text(
            text = label,
            color = c.ink2,
            fontSize = 12.sp,
            fontWeight = FontWeight.Bold
        )
    }
}
