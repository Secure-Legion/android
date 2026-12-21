package com.securelegion.ui.adapters

import android.graphics.Color
import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.ImageView
import android.widget.TextView
import androidx.recyclerview.widget.DiffUtil
import androidx.recyclerview.widget.ListAdapter
import androidx.recyclerview.widget.RecyclerView
import com.airbnb.lottie.LottieAnimationView
import com.securelegion.R
import com.securelegion.design.ChatTints
import com.securelegion.database.entities.Message
import com.securelegion.utils.MessageDeliveryUi
import com.securelegion.views.AvatarView
import pl.droidsonroids.gif.GifDrawable
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * RecyclerView adapter for CRDT group chat messages.
 *
 * Uses GroupChatMessage - a UI-only data class mapped from CrdtGroupManager.CrdtMessage.
 */
class GroupMessageAdapter(
    private val onMessageClick: (GroupChatMessage) -> Unit = {},
    private val onMessageLongClick: (GroupChatMessage) -> Unit = {}
) : ListAdapter<GroupChatMessage, RecyclerView.ViewHolder>(GroupChatMessageDiffCallback()) {

    internal var chatTints: ChatTints? = null

    companion object {
        private const val VIEW_TYPE_SENT = 1
        private const val VIEW_TYPE_RECEIVED = 2
        private const val VIEW_TYPE_SYSTEM = 3
        private const val VIEW_TYPE_STICKER_SENT = 4
        private const val VIEW_TYPE_STICKER_RECEIVED = 5

        private val NAME_COLORS = arrayOf(
            "#E57373", "#F06292", "#BA68C8", "#9575CD",
            "#7986CB", "#64B5F6", "#4FC3F7", "#4DD0E1",
            "#4DB6AC", "#81C784", "#AED581", "#FF8A65",
            "#FFD54F", "#90A4AE"
        )

        fun generateNameColor(name: String): Int {
            val hash = name.hashCode()
            val index = (hash and 0x7FFFFFFF) % NAME_COLORS.size
            return Color.parseColor(NAME_COLORS[index])
        }

        private fun bindDelivery(view: TextView, message: GroupChatMessage) {
            (view.getTag(R.id.messageStatus) as? Runnable)?.let { view.removeCallbacks(it) }
            view.setTag(R.id.messageStatus, null)
            view.text = ""
            view.contentDescription = null
            view.visibility = View.GONE
            if (!message.isSentByMe || (!message.awaitingReceipt && !message.failed)) return
            val refresh = Runnable {
                val label = if (message.failed) R.string.message_status_failed else
                    MessageDeliveryUi.statusTextRes(view.context, Message.STATUS_PENDING,
                        true, false, message.timestamp)
                view.setText(label)
                view.contentDescription = view.text
                view.visibility = View.VISIBLE
            }
            refresh.run()
            if (!message.failed) MessageDeliveryUi.millisUntilAckTimeoutRefresh(
                Message.STATUS_PENDING, true, false, message.timestamp)?.let { ms ->
                view.setTag(R.id.messageStatus, refresh)
                view.postDelayed(refresh, ms)
            }
        }

        private fun formatTimestamp(timestamp: Long): String {
            val sdf = SimpleDateFormat("HH:mm", Locale.getDefault())
            return sdf.format(Date(timestamp))
        }

        private fun bindStickerAsset(stickerAnimation: LottieAnimationView, gifImage: ImageView, assetPath: String) {
            if (assetPath.endsWith(".gif", ignoreCase = true)) {
                stickerAnimation.visibility = View.GONE
                gifImage.visibility = View.VISIBLE
                try {
                    val gifDrawable = GifDrawable(gifImage.context.assets, assetPath)
                    gifImage.setImageDrawable(gifDrawable)
                } catch (_: Exception) {
                    gifImage.setImageDrawable(null)
                }
            } else {
                gifImage.visibility = View.GONE
                stickerAnimation.visibility = View.VISIBLE
                try {
                    stickerAnimation.setAnimation(assetPath)
                    stickerAnimation.playAnimation()
                } catch (_: Exception) {
                    stickerAnimation.cancelAnimation()
                }
            }
        }
    }

    fun refreshDeliveryLabels() {
        currentList.forEachIndexed { index, message ->
            if (message.awaitingReceipt) notifyItemChanged(index)
        }
    }

    override fun getItemViewType(position: Int): Int {
        val message = getItem(position)
        return when {
            message.messageType == "SYSTEM" -> VIEW_TYPE_SYSTEM
            message.messageType == "STICKER" && message.isSentByMe -> VIEW_TYPE_STICKER_SENT
            message.messageType == "STICKER" && !message.isSentByMe -> VIEW_TYPE_STICKER_RECEIVED
            message.isSentByMe -> VIEW_TYPE_SENT
            else -> VIEW_TYPE_RECEIVED
        }
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
        val inflater = LayoutInflater.from(parent.context)
        return when (viewType) {
            VIEW_TYPE_SENT -> {
                val view = inflater.inflate(R.layout.item_message_sent, parent, false)
                SentMessageViewHolder(view)
            }
            VIEW_TYPE_RECEIVED -> {
                val view = inflater.inflate(R.layout.item_group_message_received, parent, false)
                ReceivedMessageViewHolder(view)
            }
            VIEW_TYPE_SYSTEM -> {
                val view = inflater.inflate(R.layout.item_message_system, parent, false)
                SystemMessageViewHolder(view)
            }
            VIEW_TYPE_STICKER_SENT -> {
                val view = inflater.inflate(R.layout.item_message_sticker_sent, parent, false)
                StickerSentMessageViewHolder(view)
            }
            VIEW_TYPE_STICKER_RECEIVED -> {
                val view = inflater.inflate(R.layout.item_message_sticker_received, parent, false)
                StickerReceivedMessageViewHolder(view)
            }
            else -> throw IllegalArgumentException("Invalid view type: $viewType")
        }
    }

    override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
        val message = getItem(position)
        when (holder) {
            is SentMessageViewHolder -> {
                holder.bubble.backgroundTintList = chatTints?.outgoing
                holder.bind(message, onMessageClick, onMessageLongClick)
            }
            is ReceivedMessageViewHolder -> {
                holder.bubble.backgroundTintList = chatTints?.incoming
                val color = generateNameColor(message.senderId.ifEmpty { message.senderName })
                holder.senderNameView.setTextColor(chatTints?.senderName(color) ?: color)
                holder.bind(message, onMessageClick, onMessageLongClick)
            }
            is SystemMessageViewHolder -> holder.bind(message)
            is StickerSentMessageViewHolder -> holder.bind(message, onMessageClick, onMessageLongClick)
            is StickerReceivedMessageViewHolder -> holder.bind(message, onMessageClick, onMessageLongClick)
        }
    }

    class SentMessageViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        val bubble: View = itemView.findViewById(R.id.messageBubble)
        private val messageText: TextView = itemView.findViewById(R.id.messageText)
        private val messageStatus: TextView = itemView.findViewById(R.id.messageStatus)
        private val swipeRevealedTime: TextView = itemView.findViewById(R.id.swipeRevealedTime)

        fun bind(
            message: GroupChatMessage,
            onClick: (GroupChatMessage) -> Unit,
            onLongClick: (GroupChatMessage) -> Unit
        ) {
            messageText.text = message.text
            swipeRevealedTime.text = formatTimestamp(message.timestamp)
            bindDelivery(messageStatus, message)

            itemView.setOnClickListener { onClick(message) }
            itemView.setOnLongClickListener {
                onLongClick(message)
                true
            }
        }
    }

    class ReceivedMessageViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        private val senderAvatar: AvatarView = itemView.findViewById(R.id.senderAvatar)
        val senderNameView: TextView = itemView.findViewById(R.id.senderName)
        val bubble: View = itemView.findViewById(R.id.messageBubble)
        private val messageText: TextView = itemView.findViewById(R.id.messageText)
        private val swipeRevealedTime: TextView = itemView.findViewById(R.id.swipeRevealedTime)

        fun bind(
            message: GroupChatMessage,
            onClick: (GroupChatMessage) -> Unit,
            onLongClick: (GroupChatMessage) -> Unit
        ) {
            senderAvatar.setName(message.senderName)
            if (!message.senderProfilePhotoBase64.isNullOrEmpty()) {
                senderAvatar.setPhotoBase64(message.senderProfilePhotoBase64)
            } else {
                senderAvatar.clearPhoto()
            }

            senderNameView.text = message.senderName.ifBlank {
                itemView.context.getString(R.string.group_member_unknown)
            }

            messageText.text = message.text
            swipeRevealedTime.text = formatTimestamp(message.timestamp)

            itemView.setOnClickListener { onClick(message) }
            itemView.setOnLongClickListener {
                onLongClick(message)
                true
            }
        }
    }

    class SystemMessageViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        private val systemText: TextView = itemView.findViewById(R.id.systemMessageText)

        fun bind(message: GroupChatMessage) {
            systemText.text = message.text
        }
    }

    class StickerSentMessageViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        private val stickerAnimation: LottieAnimationView = itemView.findViewById(R.id.stickerAnimation)
        private val gifImage: ImageView = itemView.findViewById(R.id.gifImage)
        private val messageStatus: TextView = itemView.findViewById(R.id.messageStatus)
        private val swipeRevealedTime: TextView = itemView.findViewById(R.id.swipeRevealedTime)

        fun bind(
            message: GroupChatMessage,
            onClick: (GroupChatMessage) -> Unit,
            onLongClick: (GroupChatMessage) -> Unit
        ) {
            bindStickerAsset(stickerAnimation, gifImage, message.text)
            bindDelivery(messageStatus, message)
            swipeRevealedTime.text = formatTimestamp(message.timestamp)
            itemView.setOnClickListener { onClick(message) }
            itemView.setOnLongClickListener {
                onLongClick(message)
                true
            }
        }
    }

    class StickerReceivedMessageViewHolder(itemView: View) : RecyclerView.ViewHolder(itemView) {
        // This shared direct-message layout has no author line of its own.
        private val author = TextView(itemView.context).apply {
            id = R.id.senderName
            textSize = 13f
            setTextColor(context.getColor(R.color.text_primary))
            (itemView as ViewGroup).addView(this, 0)
        }
        private val stickerAnimation: LottieAnimationView = itemView.findViewById(R.id.stickerAnimation)
        private val gifImage: ImageView = itemView.findViewById(R.id.gifImage)
        private val swipeRevealedTime: TextView = itemView.findViewById(R.id.swipeRevealedTime)

        fun bind(
            message: GroupChatMessage,
            onClick: (GroupChatMessage) -> Unit,
            onLongClick: (GroupChatMessage) -> Unit
        ) {
            author.text = message.senderName.ifBlank {
                itemView.context.getString(R.string.group_member_unknown)
            }
            bindStickerAsset(stickerAnimation, gifImage, message.text)
            swipeRevealedTime.text = formatTimestamp(message.timestamp)
            itemView.setOnClickListener { onClick(message) }
            itemView.setOnLongClickListener {
                onLongClick(message)
                true
            }
        }
    }

    override fun onViewRecycled(holder: RecyclerView.ViewHolder) {
        holder.itemView.findViewById<TextView>(R.id.messageStatus)?.let { view ->
            (view.getTag(R.id.messageStatus) as? Runnable)?.let { view.removeCallbacks(it) }
            view.setTag(R.id.messageStatus, null)
        }
        super.onViewRecycled(holder)
    }

    private class GroupChatMessageDiffCallback : DiffUtil.ItemCallback<GroupChatMessage>() {
        override fun areItemsTheSame(oldItem: GroupChatMessage, newItem: GroupChatMessage): Boolean {
            return oldItem.messageId == newItem.messageId
        }

        override fun areContentsTheSame(oldItem: GroupChatMessage, newItem: GroupChatMessage): Boolean {
            return oldItem == newItem
        }
    }
}

/**
 * UI data class for group chat messages.
 * Mapped from CrdtGroupManager.CrdtMessage in the activity layer.
 */
data class GroupChatMessage(
    val messageId: String,
    val text: String,
    val timestamp: Long,
    val isSentByMe: Boolean,
    val senderName: String = "",
    val senderProfilePhotoBase64: String? = null,
    val messageType: String = "TEXT", // "TEXT", "SYSTEM", or "STICKER"
    val senderId: String = "",
    val awaitingReceipt: Boolean = false,
    val failed: Boolean = false
)
