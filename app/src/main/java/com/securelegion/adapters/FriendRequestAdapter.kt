package com.securelegion.adapters

import android.view.LayoutInflater
import android.view.View
import android.view.ViewGroup
import android.widget.TextView
import androidx.recyclerview.widget.RecyclerView
import com.securelegion.R
import com.securelegion.models.PendingFriendRequest

class FriendRequestAdapter(
    private val onAccept: (PendingFriendRequest) -> Unit,
    private val onDecline: (PendingFriendRequest) -> Unit,
    private val onCancelSent: (PendingFriendRequest) -> Unit
) : RecyclerView.Adapter<RecyclerView.ViewHolder>() {

    private val items = mutableListOf<PendingFriendRequest>()

    fun updateRequests(requests: List<PendingFriendRequest>) {
        items.clear()
        items.addAll(requests)
        notifyDataSetChanged()
    }

    override fun getItemViewType(position: Int) =
        if (items[position].direction == PendingFriendRequest.DIRECTION_INCOMING) 0 else 1

    class ReceivedViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val displayName: TextView = view.findViewById(R.id.requestDisplayName)
        val username: TextView = view.findViewById(R.id.requestUsername)
        val avatar: com.securelegion.views.AvatarView = view.findViewById(R.id.requestAvatar)
        val acceptBtn: View = view.findViewById(R.id.acceptButton)
        val declineBtn: View = view.findViewById(R.id.declineButton)
    }

    class SentViewHolder(view: View) : RecyclerView.ViewHolder(view) {
        val displayName: TextView = view.findViewById(R.id.requestDisplayName)
        val username: TextView = view.findViewById(R.id.requestUsername)
        val avatar: com.securelegion.views.AvatarView = view.findViewById(R.id.requestAvatar)
        val cancelBtn: View = view.findViewById(R.id.cancelButton)
    }

    override fun onCreateViewHolder(parent: ViewGroup, viewType: Int): RecyclerView.ViewHolder {
        val inflater = LayoutInflater.from(parent.context)
        val style = com.securelegion.design.Design(parent.context)
        return if (viewType == 0) {
            ReceivedViewHolder(inflater.inflate(R.layout.item_received_request,parent,false)).apply {
                itemView.background = style.shape(style.panel,26)
                acceptBtn.background = style.shape(style.accent,24)
                declineBtn.background = style.shape(0x22777777,24)
            }
        } else SentViewHolder(inflater.inflate(R.layout.item_sent_request,parent,false)).apply {
            itemView.background = style.shape(style.panel,26)
        }
    }

    override fun onBindViewHolder(holder: RecyclerView.ViewHolder, position: Int) {
        val request = items[position]
        val name = request.displayName.removePrefix("@")
        when (holder) {
            is ReceivedViewHolder -> {
                holder.displayName.text = name
                holder.username.text = "@$name"
                holder.avatar.setName(name)
                holder.acceptBtn.setOnClickListener { onAccept(request) }
                holder.declineBtn.setOnClickListener { onDecline(request) }
            }
            is SentViewHolder -> {
                holder.displayName.text = name
                holder.username.text = "@$name"
                holder.avatar.setName(name)
                holder.cancelBtn.setOnClickListener { onCancelSent(request) }
            }
        }
    }

    override fun getItemCount() = items.size
    fun isEmpty() = items.isEmpty()
}
